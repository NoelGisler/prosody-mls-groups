-- Mail Topics (urn:xmpp:mail-topics:0), the user's own server
--
-- Keeps the keys, the mailbox, the settings and the backup of its users, leaves topics
-- for them, and tells their correspondents if one of them has lost all access.
-- Load it on a VirtualHost. The topics are hosted by mod_mail_service, here or elsewhere.

local st = require "util.stanza";
local promise = require "util.promise";
local jid_bare = require "util.jid".bare;
local jid_split = require "util.jid".split;
local jid_prep = require "util.jid".prep;
local cache = require "util.cache";
local throttle = require "util.throttle";
local datetime = require "util.datetime";
local hashes = require "util.hashes";
local base64 = require "util.encodings".base64;
local rostermanager = require "core.rostermanager";
local now = os.time;

local host = module.host;
local bare_sessions = prosody.bare_sessions;
local mail = module:require "mod_mail_service/mail_common";
local xmlns_mail, mkerr, bad, unknown = mail.xmlns, mail.error, mail.bad, mail.unknown;
local child, each, int, elem = mail.child, mail.each, mail.int, mail.el;

mail.serve_blobs("/mail");

local retention_days = module:get_option_number("mail_retention_days", 30);
local unfetched = module:get_option_string("mail_unfetched", "keep"); -- or "delete"
local backup_limit = module:get_option_number("mail_backup_limit", 500 * 1024 * 1024);
local max_letter = module:get_option_number("mail_max_letter", 4 * 1024 * 1024);
local max_file = module:get_option_number("mail_max_file", 100 * 1024 * 1024);
local max_private = module:get_option_number("mail_max_private_size", 1024 * 1024);
local stranger_topics_per_day = module:get_option_number("mail_stranger_topics_per_day", 30);
local lookups_per_hour = module:get_option_number("mail_directory_lookups_per_hour", 60);
local repeat_days = 35; -- how long departures and notices are repeated, at least 30 days
local max_page, max_page_bytes = 100, 400000;

if unfetched ~= "keep" and unfetched ~= "delete" then error("mail_unfetched has to be \"keep\" or \"delete\""); end

local key_store = module:open_store("mail_keys"); -- { certificate, fingerprint, earlier = { [fingerprint] = certificate }, backup, link }
local private_store = module:open_store("mail_private"); -- { version, data }
local meta_store = module:open_store("mail_mailbox"); -- { cursor (the last one), fetched, purged (the last one that was deleted) }
local index_store = module:open_store("mail_index"); -- by user: { [cursor] = what is described below }
local index_map = module:open_store("mail_index", "map");
local item_store = module:open_store("mail_items"); -- by "user/hash of the topic/ID of the entry"
local settings_store = module:open_store("mail_settings"); -- by user: { [topic] = { muted, accepted, keep, read = { [side or "main"] = ID } } }
local settings_map = module:open_store("mail_settings", "map");
local left_store = module:open_store("mail_left"); -- by user: { [topic] = { time, block, pending, told } }
local left_map = module:open_store("mail_left", "map");
local author_store = module:open_store("mail_correspondents"); -- by user: { [jid] = true }
local author_map = module:open_store("mail_correspondents", "map");
local notice_store = module:open_store("mail_notices"); -- by user: { time, stamp, to = { [jid] = true } }

local all_stores = { key_store, private_store, meta_store, index_store, settings_store, left_store, author_store, notice_store };

local function must(what, ok, err)
	if not ok then error("Could not store "..what..": "..tostring(err)); end
end

local function read(store, username)
	local data, err = store:get(username);
	if err then error("Could not read the mail data of "..username..": "..tostring(err)); end
	return data;
end

module:hook("account-disco-info", function (event)
	local reply = event.reply or event.stanza;
	local username = jid_split(reply.attr.from);
	if username and key_store:get(username) then reply:tag("feature", { var = xmlns_mail }):up(); end
end);

-- Clients look for a mail service in the disco#items of their server. Prosody lists only components
-- directly below the host there. If none of them is a mail service, this adds those further down, such as
-- mail.xmpp.example.org for example.org, or else all of this Prosody.
module:hook("host-disco-items", function (event)
	local below, others, listed = {}, {}, {};
	for name, other in pairs(prosody.hosts) do
		if other.type == "component" and other.modules and other.modules.mail_service then
			if name:match("%.(.*)") == host then return; end
			local context = module:context(name);
			if not context:get_option_boolean("disco_hidden") then
				local list = name:sub(-#host - 1) == "."..host and below or others;
				list[#list+1] = { jid = name, name = context:get_option_string("name") };
			end
		end
	end
	for _, item in ipairs(module:get_option_array("disco_items", {})) do listed[item[1]] = true; end
	for _, item in ipairs(below[1] and below or others) do
		if not listed[item.jid] then event.reply:tag("item", item):up(); end
	end
end);

local function sessions_of(username)
	local user = bare_sessions[username.."@"..host];
	return user and user.sessions or {};
end

-- 'only_mail' leaves out clients that have shown no sign of knowing mail or of being available
local function tell_sessions(username, el, except)
	local bare, told = username.."@"..host, false;
	for _, session in pairs(sessions_of(username)) do
		if session ~= except and session.full_jid and (session.presence or session.uses_mail) then
			session.send(st.message({ type = "headline", from = bare, to = session.full_jid }):add_child(st.clone(el)));
			told = true;
		end
	end
	return told;
end

-- Keys (section 6) ------------------------------------------------------------------

-- The fingerprint of a certificate, which is a hash of its first packet. Only what the
-- specification allows is accepted: a version 6 key for Ed25519.
local function fingerprint_of(certificate)
	local tag, length = certificate:byte(1, 2);
	if tag ~= 0xc6 or length ~= 42 or #certificate < 44 or certificate:byte(3) ~= 6 or certificate:byte(8) ~= 27 then return nil; end
	return hashes.sha256("\155\0\0\0\42"..certificate:sub(3, 44), true);
end

local function base64_child(el, name, max)
	local c = child(el, name);
	if not c then return nil; end
	local raw = mail.decode(c:get_text());
	if not raw then error(bad("Invalid Base64 in <"..name.."/>")); end
	if #raw > max then error(mkerr("modify", "policy-violation", nil, "Too large")); end
	return base64.encode(raw), raw, c;
end

local function certificate_element(certificate) return elem("certificate"):text(certificate); end

local notify_correspondents, note_private; -- defined below

local function set_keys(el, username, origin)
	local data = read(key_store, username);
	local certificate, raw = base64_child(el, "certificate", 16384);
	local backup = base64_child(el, "key-backup", 262144);
	local statement, _, link = base64_child(el, "key-link", 4096);
	local replace = el.attr.replace;
	if replace and replace ~= "stolen" and replace ~= "lost" then error(bad("Invalid 'replace'")); end
	local changed = false;
	if certificate then
		local fingerprint = fingerprint_of(raw);
		if not fingerprint then error(mkerr("modify", "not-acceptable", nil, "Unsupported kind of key")); end
		if not data then
			data = { certificate = certificate, fingerprint = fingerprint, earlier = {} };
		elseif data.fingerprint == fingerprint then
			data.certificate = certificate;
		elseif not replace then
			error(mkerr("cancel", "conflict", nil, "The account has another key"));
		else
			data.earlier[data.fingerprint] = data.certificate;
			data.certificate, data.fingerprint, data.link = certificate, fingerprint, nil;
			data.backup = nil; -- belongs to the old key
			changed = true;
		end
	elseif not data then
		error(mkerr("cancel", "item-not-found", nil, "There is no certificate"));
	end
	data.backup = backup or data.backup;
	if statement then
		local by_mail, by_chat = mail.decode(link.attr.mail), mail.decode(link.attr.chat);
		if not by_mail or not by_chat or #by_mail > 2048 or #by_chat ~= 64 then error(bad("Invalid signature in <key-link/>")); end
		data.link = { statement = statement, mail = base64.encode(by_mail), chat = base64.encode(by_chat) };
	end
	must("the keys of "..username, key_store:set(username, data));
	if changed then
		module:log("info", "%s has a new mail key (%s)", username, replace);
		tell_sessions(username, certificate_element(certificate), origin);
		if replace == "lost" then notify_correspondents(username); end
	end
	return true;
end

local function link_element(link)
	return elem("key-link", { mail = link.mail, chat = link.chat }):text(link.statement);
end

local function get_keys(_, username)
	local data = read(key_store, username);
	local reply = elem("keys");
	if data then
		reply:add_child(certificate_element(data.certificate));
		if data.backup then reply:text_tag("key-backup", data.backup); end
		if data.link then reply:add_child(link_element(data.link)); end
	end
	return reply;
end

local function is_blocked_topic(username, topic)
	local left = topic and left_map:get(username, topic);
	return left and left.block or false;
end

local function get_certificate(el, username)
	local data = read(key_store, username);
	local fingerprint = el.attr.fingerprint;
	if not data or is_blocked_topic(username, el.attr.topic) then error(unknown()); end
	local certificate = data.certificate;
	if fingerprint and fingerprint ~= data.fingerprint then certificate = data.earlier[fingerprint]; end
	if not certificate then error(unknown()); end
	return certificate_element(certificate);
end

local function get_link(_, username)
	local data = read(key_store, username);
	if not data or not data.link then error(unknown()); end
	return link_element(data.link);
end

local function get_private(_, username)
	local data = read(private_store, username);
	if not data then return elem("private"); end
	return elem("private", { version = int(data.version) }):text(data.data);
end

local function set_private(el, username)
	local raw = mail.decode(el:get_text());
	local version = tonumber(el.attr.version);
	if not raw or not version or version % 1 ~= 0 then error(bad("Version or content is missing")); end
	if #raw > max_private then error(mkerr("modify", "policy-violation", nil, "Too large")); end
	local data = read(private_store, username);
	if version ~= (data and data.version or 0) + 1 then error(mkerr("cancel", "conflict", nil, "Another version is stored")); end
	must("the private data of "..username, private_store:set(username, { version = version, data = base64.encode(raw) }));
	note_private(username);
	return true;
end

-- The mailbox (section 9.2) -------------------------------------------------------------
--
-- The index has a description for each cursor:
--   kind = "entry": topic, id, time, size, side, prev, first (nothing before it is missing),
--                   missing (it has no letter), backup (it is kept)
--   kind = "topic": topic (its settings, always the current ones)
--   kind = "private": the version of the private data, always the current one
--   kind = "lost":  account, stamp, time

local boxes = setmetatable({}, { __mode = "v" }); -- one object for each user
local recent = cache.new(module:get_option_number("mail_cache_size", 200));

local function name_of(topic, id) return id and topic.." "..id or topic; end

-- Of what there is only once in a mailbox. Addresses of topics contain an @, so they can't be mistaken for "private".
local function name_of_item(item)
	return item.topic and name_of(item.topic, item.id) or item.kind == "private" and "private" or nil;
end

-- Name of an entry in the store, and as the owner of files
local function item_key(username, topic, id)
	return username.."/"..hashes.sha1(topic, true):sub(1, 20).."/"..mail.to_hex(id);
end

local function get_box(username)
	local box = boxes[username];
	if not box then
		local meta = read(meta_store, username) or {};
		box = { username = username, cursor = meta.cursor or 0, fetched = meta.fetched or 0, purged = meta.purged or 0, items = {}, by_name = {}, list = {}, used = 0 };
		for key, item in pairs(read(index_store, username) or {}) do
			local cursor = tonumber(key);
			box.items[cursor] = item;
			box.list[#box.list+1] = cursor;
			box.cursor = math.max(box.cursor, cursor);
			local name = name_of_item(item);
			if name then box.by_name[name] = cursor; end
			if item.backup then box.used = box.used + item.size; end
		end
		table.sort(box.list);
		boxes[username] = box;
	end
	recent:set(username, box);
	return box;
end

local function save_meta(box)
	must("the mailbox of "..box.username, meta_store:set(box.username, { cursor = box.cursor, fetched = box.fetched, purged = box.purged }));
end

local function save_item(box, cursor)
	must("the mailbox of "..box.username, index_map:set(box.username, int(cursor), box.items[cursor]));
end

-- Takes something out of the index, not out of the store
local function unlist(box, cursor)
	local item = box.items[cursor];
	index_map:set(box.username, int(cursor), nil);
	box.items[cursor] = nil;
	local name = name_of_item(item);
	if name then box.by_name[name] = nil; end
	if item.backup then box.used = box.used - item.size; end
	for i, c in ipairs(box.list) do
		if c == cursor then table.remove(box.list, i); break; end
	end
end

local function add(box, item)
	local name = name_of_item(item);
	local old = name and box.by_name[name];
	local cursor = box.cursor + 1;
	box.items[cursor] = item;
	box.cursor = cursor;
	save_item(box, cursor);
	save_meta(box);
	if old then unlist(box, old); end
	box.list[#box.list+1] = cursor;
	if name then box.by_name[name] = cursor; end
	if item.backup then box.used = box.used + item.size; end
	return cursor;
end

-- Tells connected clients, and wakes the others with Push Notifications if that is available.
-- An unannounced change is only told to those that are connected.
local function announce(username, box, quiet)
	tell_sessions(username, elem("new", { cursor = int(box.cursor) }));
	if quiet or not prosody.hosts[host].modules.cloud_notify then return; end
	local connected, services = {}, {};
	for _, session in pairs(sessions_of(username)) do
		if session.push_identifier then connected[session.push_identifier] = true; end
	end
	for identifier, service in pairs(module:open_store("cloud_notify"):get(username) or {}) do
		if not connected[identifier] then services[identifier] = service; end
	end
	if next(services) then module:fire_event("cloud-notify-ping", { user = username, push_services = services }); end
end

-- After a change of the private data, so that the user's other devices learn of it
function note_private(username)
	local box = get_box(username);
	add(box, { kind = "private" });
	announce(username, box, true);
end

local function get_settings(username, topic) return settings_map:get(username, topic) or {}; end

local function set_settings(username, topic, settings)
	must("the settings of "..username, settings_map:set(username, topic, settings));
	return add(get_box(username), { kind = "topic", topic = topic });
end

local function topic_element(username, topic)
	local settings = get_settings(username, topic);
	local function flag(value) if value ~= nil then return value and "true" or "false"; end end
	local el = st.stanza("topic", { jid = topic, muted = flag(settings.muted), accepted = flag(settings.accepted), keep = settings.keep });
	for side, id in pairs(settings.read or {}) do
		el:tag("read", { entry = id, side = side ~= "main" and side or nil }):up();
	end
	return el;
end

local function size_of(entry)
	local size = #entry.raw + 200;
	if entry.data then size = size + entry.data.size; end
	for _, file in ipairs(entry.files) do size = size + file.size; end
	return size;
end

-- Stores an entry whose letter and files were collected in 'held'
local function store_entry(username, topic, entry, held, backup)
	local record, me = entry.record, username.."@"..host;
	local key = item_key(username, topic, entry.id);
	must("an entry for "..username, item_store:set(key, {
		record = base64.encode(entry.raw), signature = entry.signature, keys = entry.keys, data = held.data, files = held.files;
	}));
	mail.keep(held, key);
	local first = not record.previous or record.number == 1 and (mail.change_of(record, "start") ~= nil);
	for _, member in ipairs(record.members) do
		if member.jid == me and member.since == record.part and record.number == 1 then first = true; end
	end
	add(get_box(username), {
		kind = "entry", topic = topic, id = entry.id, side = record.side, time = now(), size = size_of(entry), prev = record.previous;
		first = first or nil, missing = record.data and not held.data or nil, backup = backup or nil;
	});
end

-- Drops an entry for good
local function drop(box, cursor)
	local item = box.items[cursor];
	unlist(box, cursor);
	if item.kind == "entry" then
		local key = item_key(box.username, item.topic, item.id);
		local stored = item_store:get(key);
		if stored then mail.release_all(stored, key); end
		item_store:set(key, nil);
	end
end

-- If the account has this entry already: adds new key packets, and lets the clients know.
-- Returns whether that was all there is to do. That of the author stays, except if a client of
-- the user has sent another ('own_copy').
local function has_entry(username, topic, entry, own_copy)
	local box = get_box(username);
	local cursor = box.by_name[name_of(topic, entry.id)];
	local item = cursor and box.items[cursor];
	if not item or item.missing and entry.data then return false; end
	local key = item_key(username, topic, entry.id);
	local stored = item_store:get(key);
	if not stored then return false; end
	local changed = false;
	for from, packet in pairs(entry.keys or {}) do
		local known = stored.keys and stored.keys[from];
		if known ~= packet and (from ~= "" or not known or own_copy) then
			stored.keys, changed = mail.with_key(stored.keys, from, packet), true;
		end
	end
	if changed then
		must("an entry for "..username, item_store:set(key, stored));
		local new = {};
		for k, v in pairs(item) do new[k] = v; end
		new.time = now();
		add(box, new);
		announce(username, box);
	end
	return true;
end

local function get_mailbox(el, username)
	local box = get_box(username);
	local reply = elem("mailbox");
	local after = 0;
	if el.attr.after then
		after = tonumber(el.attr.after);
		if not after or after % 1 ~= 0 or after < 0 or after > box.cursor then
			-- Not from this mailbox, for example because the server was restored from a backup
			after, reply.attr.gap = 0, "true";
		else
			if after < box.purged then reply.attr.gap = "true"; end
			if after > box.fetched then
				box.fetched = after;
				save_meta(box);
			end
		end
	end
	local max = math.min(tonumber(el.attr.max) or 50, max_page);
	local cursor, count, bytes, complete = after, 0, 0, true;
	for _, c in ipairs(box.list) do
		if c > after then
			local item, el_item = box.items[c], nil;
			if count >= max then complete = false; break; end
			if item.kind == "entry" then
				local key = item_key(username, item.topic, item.id);
				local stored = item_store:get(key);
				if stored then
					bytes = bytes + mail.weight(stored);
					if count > 0 and bytes > max_page_bytes then complete = false; break; end
					el_item = mail.entry_element(stored, key, stored.keys);
					el_item.attr.topic = item.topic;
				end
			elseif item.kind == "topic" then
				el_item = topic_element(username, item.topic);
			elseif item.kind == "private" then
				local data = read(private_store, username);
				el_item = data and st.stanza("private", { version = int(data.version) });
			else
				el_item = st.stanza("access-lost", { account = item.account, stamp = item.stamp });
			end
			if el_item then
				reply:add_child(el_item);
				count = count + 1;
			end
			cursor = c;
		end
	end
	if complete then
		cursor, reply.attr.complete = box.cursor, "true";
	end
	reply.attr.cursor = int(cursor);
	return reply;
end

local function get_storage(_, username)
	return elem("storage", {
		retention = int(math.floor(retention_days)), unfetched = unfetched;
		["backup-limit"] = int(backup_limit), ["backup-used"] = int(get_box(username).used);
	});
end

-- Settings and backup (section 10) -----------------------------------------------------------

local function backup_full(needed, used)
	return mkerr("cancel", "resource-constraint", elem("backup-full", { needed = int(needed), limit = int(backup_limit), used = int(used) }));
end

-- The entries that the user's copy of a topic refers to, but lacks
local function missing_entries(box, topic)
	local el = elem("kept", { ["backup-limit"] = int(backup_limit), ["backup-used"] = int(box.used) });
	local listed = {};
	local function list(id)
		if not listed[id] then el:tag("missing", { entry = id }):up(); end
		listed[id] = true;
	end
	for _, cursor in ipairs(box.list) do
		local item = box.items[cursor];
		if item.kind == "entry" and item.topic == topic then
			if item.missing then list(item.id); end
			if item.prev and not item.first and not box.by_name[name_of(topic, item.prev)] then list(item.prev); end
		end
	end
	return el;
end

local function set_topic(el, username)
	local topic = el.attr.jid;
	if not topic or not mail.is_account(topic) then error(bad("Invalid 'jid'")); end
	local box, settings = get_box(username), get_settings(username, topic);
	for _, name in ipairs { "muted", "accepted" } do
		if el.attr[name] then
			settings[name] = mail.bool(el.attr[name]);
			if settings[name] == nil then error(bad("Invalid '"..name.."'")); end
		end
	end
	for _, read_el in ipairs(each(el, "read")) do
		local side = read_el.attr.side;
		if not mail.is_hash(read_el.attr.entry) or side and not mail.is_side(side) then error(bad("Invalid <read/>")); end
		settings.read = settings.read or {};
		settings.read[side or "main"] = read_el.attr.entry;
	end
	local keep = el.attr.keep;
	if keep then
		if keep ~= "yes" and keep ~= "no" then error(bad("Invalid 'keep'")); end
		local concerned, more = {}, 0;
		for _, cursor in ipairs(box.list) do
			local item = box.items[cursor];
			if item.kind == "entry" and item.topic == topic and (item.backup or false) ~= (keep == "yes") then
				concerned[#concerned+1] = cursor;
				more = more + item.size;
			end
		end
		if keep == "yes" and more > 0 and box.used + more > backup_limit then error(backup_full(more, box.used)); end
		for _, cursor in ipairs(concerned) do
			box.items[cursor].backup = keep == "yes" or nil;
			save_item(box, cursor);
		end
		box.used = box.used + (keep == "yes" and more or -more);
		settings.keep = keep;
	end
	set_settings(username, topic, settings);
	announce(username, box, true);
	if keep then return missing_entries(box, topic); end
	return true;
end

local function set_store(el, username)
	local topic = el.attr.topic;
	if not topic or not mail.is_account(topic) then error(bad("Invalid 'topic'")); end
	local keep = get_settings(username, topic).keep;
	if keep ~= "yes" and keep ~= "partial" then error(mkerr("cancel", "not-allowed", nil, "The topic is not backed up")); end
	local entries, more = {}, 0;
	for i, entry_el in ipairs(each(el, "entry")) do
		local entry = mail.parse_entry(entry_el);
		if not mail.is_complete(entry) then error(bad("The letter or a file is missing")); end
		entries[i] = entry;
		local box = get_box(username);
		local item = box.items[box.by_name[name_of(topic, entry.id)]];
		if not item or not item.backup then more = more + size_of(entry); end
	end
	local function check(size)
		local used = get_box(username).used;
		if used + size > backup_limit then error(backup_full(size, used)); end
	end
	check(more);
	local work = promise.resolve();
	for _, entry in ipairs(entries) do
		work = work:next(function ()
			local function known()
				if not has_entry(username, topic, entry, true) then return false; end
				local box = get_box(username);
				local cursor = box.by_name[name_of(topic, entry.id)];
				local item = box.items[cursor];
				if not item.backup then
					check(item.size);
					item.backup, box.used = true, box.used + item.size;
					save_item(box, cursor);
				end
				return true;
			end
			if known() then return; end
			return mail.collect(entry.data, entry.files, max_letter, max_file):next(function (held)
				local ok, done = pcall(function ()
					if known() then return true; end
					check(size_of(entry));
				end);
				if not ok or done then
					mail.drop(held);
					if not ok then error(done); end
					return;
				end
				store_entry(username, topic, entry, held, true);
			end);
		end);
	end
	return work:next(function ()
		announce(username, get_box(username), true);
		return true;
	end);
end

-- Leaving and blocking (sections 8.8 and 8.9) ---------------------------------------------------

local leaving = {}; -- { ["user topic"] = { username, topic } }: what a topic has not confirmed yet

local function set_left(username, topic, left)
	must("that "..username.." has left a topic", left_map:set(username, topic, left));
end

local function send_leave(username, topic)
	local name = username.." "..topic;
	local task = leaving[name];
	local left = left_map:get(username, topic);
	if not left or not left.pending then leaving[name] = nil; return; end
	if task and task.sending then return; end
	task = task or { username = username, topic = topic, tries = 0 };
	leaving[name] = task;
	task.sending, task.tries = true, task.tries + 1;
	local function finished()
		leaving[name] = nil;
		left = left_map:get(username, topic);
		if left and left.pending then
			left.pending = nil;
			set_left(username, topic, left);
		end
	end
	mail.send_iq("set", username.."@"..host, topic, elem("leave")):next(finished, function (e)
		task.sending = nil;
		if type(e) == "table" and e.condition == "item-not-found" then return finished(); end
		if now() - left.time > repeat_days * 86400 then return finished(); end
		if task.tries < 5 then
			module:add_timer(mail.backoff(task.tries), function ()
				if leaving[name] == task then send_leave(username, topic); end
			end);
		end
	end):catch(function (e) module:log("error", "Leaving %s: %s", topic, e); end);
end

local function set_leave(el, username)
	local topic, block = el.attr.topic, el.attr.block;
	if not topic or not mail.is_account(topic) then error(bad("Invalid 'topic'")); end
	if block then
		block = mail.bool(block);
		if block == nil then error(bad("Invalid 'block'")); end
	end
	local left = left_map:get(username, topic);
	if block == false then
		if left then
			left.block = nil;
			set_left(username, topic, left);
		end
		return true;
	end
	if not left then
		left = { time = now(), pending = true };
	elseif not left.pending then
		left.time, left.pending = now(), true;
	end
	left.block = block or left.block;
	set_left(username, topic, left);
	send_leave(username, topic);
	return true;
end

-- Accepting deliveries (section 9.1) ----------------------------------------------------------------

local function refused() return mkerr("cancel", "forbidden"); end

local function has_blocked(username, jid)
	local list = module:open_store("blocklist"):get(username);
	local _, domain = jid_split(jid);
	return list ~= nil and (list[jid] or list[domain]) and true or false;
end

local stranger_throttles = cache.new(1000);
local function check_stranger(username, author)
	local roster = rostermanager.load_roster(username, host);
	if author == username.."@"..host or roster and roster[author] then return; end
	local t = stranger_throttles:get(username);
	if not t then
		t = throttle.create(stranger_topics_per_day, 86400);
		stranger_throttles:set(username, t);
	end
	if not t:poll(1) then
		module:log("info", "Refused a topic from %s for %s: too many from strangers", author, username);
		error(refused());
	end
end

-- Fails if the user doesn't want this. Returns what has to be done once the entry is stored.
local function check_delivery(username, topic, record)
	local me = username.."@"..host;
	local start, continues = mail.change_of(record, "start"), record.continues;
	local added, departure = mail.change_of(record, "add", me), mail.change_of(record, "left", me);
	local left = left_map:get(username, topic);
	if start and continues and left_map:get(username, continues) then error(refused()); end
	if left then
		if departure and not left.told then
			-- The last entry, by which the user's other devices learn of the departure
			return function ()
				left.told = true;
				set_left(username, topic, left);
			end;
		elseif left.block or not added then
			error(refused());
		end
		return function () set_left(username, topic, nil); end;
	end
	if start and not record.side and record.author and has_blocked(username, record.author) then error(refused()); end
	return function () end;
end

local arriving = {}; -- entries whose files are being fetched

local function deliver(el, stanza)
	local username, topic = jid_split(stanza.attr.to), stanza.attr.from;
	if not mail.is_account(topic) then error(refused()); end
	if not read(key_store, username) then error(unknown()); end
	local work = promise.resolve();
	for _, entry_el in ipairs(each(el, "entry")) do
		local entry = mail.parse_entry(entry_el);
		local record = entry.record;
		if not entry.signature and record.topic == topic then error(bad("The signature is missing")); end
		work = work:next(function ()
			check_delivery(username, topic, record);
			if has_entry(username, topic, entry) then return; end
			if record.author and not record.side and (mail.change_of(record, "start") or mail.change_of(record, "add", username.."@"..host)) then
				check_stranger(username, record.author);
			end
			local name = username.." "..topic.." "..entry.id;
			if arriving[name] then return arriving[name]; end
			local arrival = mail.collect(entry.data, entry.files, max_letter, max_file):next(function (held)
				local ok, after = pcall(check_delivery, username, topic, record);
				if not ok then
					mail.drop(held);
					error(after);
				end
				local settings, box, backup = get_settings(username, topic), get_box(username), false;
				-- A copy without a letter that is replaced now
				local old = box.by_name[name_of(topic, entry.id)];
				if old then
					local stored = item_store:get(item_key(username, topic, entry.id));
					for from, packet in pairs(stored and stored.keys or {}) do
						if not (entry.keys and entry.keys[from]) then entry.keys = mail.with_key(entry.keys, from, packet); end
					end
					drop(box, old);
				end
				if settings.keep == "yes" or settings.keep == "partial" then
					backup = box.used + size_of(entry) <= backup_limit;
					if not backup and settings.keep == "yes" then
						settings.keep = "partial";
						set_settings(username, topic, settings);
					end
				end
				store_entry(username, topic, entry, held, backup);
				if entry.data and record.author and record.author ~= username.."@"..host and mail.is_account(record.author) then
					author_map:set(username, record.author, true);
				end
				after();
				announce(username, box, settings.muted or record.author == username.."@"..host);
			end);
			arriving[name] = arrival;
			local function clear() arriving[name] = nil; end
			arrival:next(clear, clear);
			return arrival;
		end);
	end
	return work:next(function () return true; end);
end

-- Receipts, and requests of other members for letters, go to all connected clients and are not stored
module:hook("message/bare", function (event)
	local stanza = event.stanza;
	if not (stanza:get_child("positions", xmlns_mail) or stanza:get_child("wanted", xmlns_mail)) or stanza.attr.type ~= "headline" then return; end
	local username, topic = jid_split(stanza.attr.to), stanza.attr.from;
	if mail.is_account(topic) and not left_map:get(username, topic) then
		for _, session in pairs(sessions_of(username)) do
			if session.full_jid and (session.presence or session.uses_mail) then
				local copy = st.clone(stanza);
				copy.attr.to = session.full_jid;
				session.send(copy);
			end
		end
	end
	return true;
end, 1);

-- Notice about lost access (section 11) ----------------------------------------------------------------

local notices = {}; -- { [username] = true }: users with notices that were not confirmed

local function send_notices(username)
	local notice = notice_store:get(username);
	if not notice then notices[username] = nil; return; end
	if now() - notice.time > repeat_days * 86400 or not next(notice.to) then
		notices[username] = nil;
		notice.to = {};
		notice_store:set(username, notice);
		return;
	end
	notices[username] = true;
	for jid in pairs(notice.to) do
		mail.send_iq("set", host, jid, elem("access-lost", { account = username.."@"..host, stamp = notice.stamp })):next(function () return true; end, function (e)
			-- An account that doesn't exist or has no mail needs no notice
			return type(e) == "table" and e.condition == "item-not-found";
		end):next(function (done)
			local current = notice_store:get(username);
			if done and current and current.stamp == notice.stamp then
				current.to[jid] = nil;
				notice_store:set(username, current);
			end
		end):catch(function (e) module:log("error", "Notice about lost access: %s", e); end);
	end
end

function notify_correspondents(username)
	local last = notice_store:get(username);
	if last and now() - last.time < 86400 then return; end -- at most one a day
	local to = {};
	for jid in pairs(author_store:get(username) or {}) do
		if not has_blocked(username, jid) then to[jid] = true; end
	end
	must("the notices of "..username, notice_store:set(username, { time = now(), stamp = datetime.datetime(), to = to }));
	send_notices(username);
end

local function receive_lost(el, stanza, origin)
	local username = jid_split(stanza.attr.to);
	local account, stamp = el.attr.account, el.attr.stamp;
	local _, domain = jid_split(account or "");
	if not account or not mail.is_account(account) or stanza.attr.from ~= domain or not mail.is_authenticated(origin, domain) then
		module:log("warn", "Refused a notice about lost access of %s from %s", account, stanza.attr.from);
		error(mkerr("auth", "forbidden"));
	end
	if not datetime.parse(stamp or "") then error(bad("Invalid 'stamp'")); end
	if not read(key_store, username) then error(unknown()); end
	local box = get_box(username);
	for _, item in pairs(box.items) do
		if item.kind == "lost" and item.account == account and now() - item.time < 86400 then return true; end
	end
	add(box, { kind = "lost", account = account, stamp = datetime.datetime(datetime.parse(stamp)), time = now() });
	announce(username, box);
	return true;
end

local function get_correspondents(_, username)
	local reply = elem("correspondents");
	local list = {};
	for jid in pairs(read(author_store, username) or {}) do list[#list+1] = jid; end
	table.sort(list);
	for _, jid in ipairs(list) do reply:tag("correspondent", { jid = jid }):up(); end
	return reply;
end

local function set_correspondents(el, username)
	for _, forget in ipairs(each(el, "forget")) do
		local jid = jid_prep(forget.attr.jid);
		if not jid then error(bad("Invalid 'jid'")); end
		author_map:set(username, jid, nil);
	end
	return true;
end

-- No client may send anything that looks like the notice
local function contains_notice(el)
	for _, c in ipairs(el.tags) do
		if c.name == "access-lost" and c.attr.xmlns == xmlns_mail or contains_notice(c) then return true; end
	end
	return false;
end

local function refuse_forgery(event)
	local origin, stanza = event.origin, event.stanza;
	if origin.type ~= "c2s" or not contains_notice(stanza) then return; end
	module:log("warn", "%s tried to send a notice about lost access", origin.full_jid);
	if stanza.attr.type ~= "error" and stanza.attr.type ~= "result" then origin.send(st.error_reply(stanza, "auth", "forbidden")); end
	return true;
end
for _, kind in ipairs { "iq", "message", "presence" } do
	for _, target in ipairs { "bare", "full", "host", "self" } do
		module:hook("pre-"..kind.."/"..target, refuse_forgery, 1000);
	end
end

-- Key directory, asked on behalf of the user (Mail History, section 6) ------------------------------------------------

local lookups = cache.new(500);
local lookup_throttles = cache.new(1000);

local function get_service_keys(el, username)
	local service, directory = el.attr.service, el.attr.directory;
	local function is_domain(jid)
		local node, domain, resource = jid_split(jid);
		return domain and not node and not resource and jid_prep(jid) == jid;
	end
	if not is_domain(service) or not is_domain(directory) then error(bad("Invalid 'service' or 'directory'")); end
	local known = lookups:get(service.." "..directory);
	if known and now() - known.time < 86400 then return st.clone(known.reply); end
	local t = lookup_throttles:get(username);
	if not t then
		t = throttle.create(lookups_per_hour, 3600);
		lookup_throttles:set(username, t);
	end
	if not t:poll(1) then error(mkerr("wait", "resource-constraint", nil, "Too many requests, try again later")); end
	return mail.send_iq("get", host, directory, mail.history_el("service-keys", { service = service })):next(function (event)
		local reply = event.stanza:get_child("service-keys", mail.xmlns_history);
		if not reply or reply.attr.service ~= service then error(mkerr("cancel", "undefined-condition", nil, "The directory sent an invalid reply")); end
		lookups:set(service.." "..directory, { time = now(), reply = st.clone(reply) });
		return reply;
	end);
end

-- Requests ------------------------------------------------------------------------------------------------------

local own = {
	["get:keys"] = get_keys, ["set:keys"] = set_keys;
	["get:certificate"] = get_certificate, ["get:key-link"] = get_link;
	["get:private"] = get_private, ["set:private"] = set_private;
	["get:mailbox"] = get_mailbox, ["get:storage"] = get_storage;
	["set:topic"] = set_topic, ["set:store"] = set_store, ["set:leave"] = set_leave;
	["get:correspondents"] = get_correspondents, ["set:correspondents"] = set_correspondents;
};
local function hook_own(name, xmlns, f)
	local iq_type, el_name = name:match("^(%a+):(.+)$");
	module:hook("iq-"..iq_type.."/self/"..xmlns..":"..el_name, mail.handler(function (el, _, origin)
		origin.uses_mail = true;
		return f(el, origin.username, origin);
	end));
end
for name, f in pairs(own) do hook_own(name, xmlns_mail, f); end
hook_own("get:service-keys", mail.xmlns_history, get_service_keys);
module:add_feature(mail.xmlns_history.."#directory");

module:hook("iq/bare", function (event)
	local stanza = event.stanza;
	local el = stanza.tags[1];
	if (stanza.attr.type ~= "get" and stanza.attr.type ~= "set") or not el or el.attr.xmlns ~= xmlns_mail then return; end
	local name = stanza.attr.type..":"..el.name;
	local username = jid_split(stanza.attr.to);
	if name == "get:certificate" or name == "get:key-link" then
		return mail.handler(function () return own[name](el, username); end)(event);
	elseif name == "set:deliver" then
		return mail.handler(deliver)(event);
	elseif name == "set:access-lost" then
		return mail.handler(receive_lost)(event);
	end
end, 1);

-- Regular work ---------------------------------------------------------------------------------------------------------

local function users_of(store)
	local list = {};
	for username in store:users() do list[#list+1] = username; end
	return list;
end

module:daily("Delete old mail", function ()
	for _, username in ipairs(users_of(index_store)) do
		local box, old = get_box(username), {};
		for _, cursor in ipairs(box.list) do
			local item = box.items[cursor];
			if item.kind ~= "topic" and item.kind ~= "private" and not item.backup and now() - item.time > retention_days * 86400 and (unfetched == "delete" or cursor <= box.fetched) then
				old[#old+1] = cursor;
			end
		end
		if old[1] then
			box.purged = math.max(box.purged, old[#old]);
			save_meta(box);
			for _, cursor in ipairs(old) do drop(box, cursor); end
			module:log("debug", "Deleted %d old entries of %s", #old, username);
		end
	end
end);

module:hourly("Repeat mail departures and notices", function ()
	for _, task in pairs(leaving) do send_leave(task.username, task.topic); end
	for username in pairs(notices) do send_notices(username); end
end);

module:add_timer(module:get_option_number("mail_startup_delay", 10), function ()
	for _, username in ipairs(users_of(left_store)) do
		for topic, left in pairs(left_store:get(username) or {}) do
			if left.pending then send_leave(username, topic); end
		end
	end
	for _, username in ipairs(users_of(notice_store)) do send_notices(username); end
end);

module:hook_global("user-deleted", function (event)
	if event.host ~= host then return; end
	local username = event.username;
	local ok, box = pcall(get_box, username);
	if ok then
		local cursors = {};
		for i, cursor in ipairs(box.list) do cursors[i] = cursor; end
		for _, cursor in ipairs(cursors) do drop(box, cursor); end
	end
	boxes[username], notices[username] = nil, nil;
	recent:set(username, nil);
	for _, store in ipairs(all_stores) do store:set(username, nil); end
end);
