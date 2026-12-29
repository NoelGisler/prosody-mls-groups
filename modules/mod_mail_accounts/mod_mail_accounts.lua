-- Mail Topics (urn:xmpp:mail-topics:1), the user's own server
--
-- Keeps the wrapped keys, the mailbox, the settings and the backup of its users, leaves topics
-- for them, and tells the authors of waiting letters if one of them has lost all access.
-- Load it on a VirtualHost. It needs mod_mls there, which knows the user's devices. The topics are hosted by mod_mail_service, here or elsewhere.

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
local each, int, elem = mail.each, mail.int, mail.el;
local xmlns_mls = "urn:xmpp:mls:0";

module:depends("mls");
mail.serve_blobs("/mail");

local retention_days = module:get_option_number("mail_retention_days", 30);
local unfetched = module:get_option_string("mail_unfetched", "keep"); -- or "delete"
local backup_limit = module:get_option_number("mail_backup_limit", 500 * 1024 * 1024);
local max_letter = module:get_option_number("mail_max_letter", 4 * 1024 * 1024);
local max_file = module:get_option_number("mail_max_file", 100 * 1024 * 1024);
local max_private = module:get_option_number("mail_max_private_size", 1024 * 1024);
local stranger_topics_per_day = module:get_option_number("mail_stranger_topics_per_day", 30);
local invitations_per_hour = module:get_option_number("mail_invitations_per_hour", 60); -- by one author, or for one topic
local max_topic_keys = module:get_option_number("mail_max_topic_keys", 100000);
local delivery_days = 30; -- a letter can take so long after its key
local repeat_days = 35; -- how long departures and notices are repeated, at least 30 days
local max_page, max_page_bytes, max_page_keys = 100, 400000, 500;

if unfetched ~= "keep" and unfetched ~= "delete" then error("mail_unfetched has to be \"keep\" or \"delete\""); end

local key_store = module:open_store("mail1_keys"); -- { id, backup }
local topic_key_store = module:open_store("mail1_topic_keys"); -- by user: { ["group-id epoch"] = { topic, side, id (of the mail key), key, n (order of storing), time } }
local topic_key_map = module:open_store("mail1_topic_keys", "map");
local private_store = module:open_store("mail1_private"); -- { version, data }
local meta_store = module:open_store("mail1_mailbox"); -- { cursor (the last one), fetched, purged (the last one that was deleted) }
local index_store = module:open_store("mail1_index"); -- by user: { [cursor] = what is described below }
local index_map = module:open_store("mail1_index", "map");
local item_store = module:open_store("mail1_items"); -- by "user/hash of the topic/ID of the entry"
local settings_store = module:open_store("mail1_settings"); -- by user: { [topic] = { muted, accepted, keep, read = { [side or "main"] = ID } } }
local settings_map = module:open_store("mail1_settings", "map");
local member_store = module:open_store("mail1_member"); -- by user: { [topic] = time of the record since which we know it }
local member_map = module:open_store("mail1_member", "map");
local left_store = module:open_store("mail1_left"); -- by user: { [topic] = { time, block, pending, told } }
local left_map = module:open_store("mail1_left", "map");
local account_store = module:open_store("mail1_account"); -- { enabled, lost (the identity reset that was announced) }
local report_store = module:open_store("mail1_delivered"); -- by user: { [topic and side] = what the topic has not been told yet }
local report_map = module:open_store("mail1_delivered", "map");
local held_store = module:open_store("mail1_held"); -- by user: { [topic] = true }: delivery is not reported for these
local held_map = module:open_store("mail1_held", "map");
local old_author_store = module:open_store("mail1_correspondents"); -- no longer kept, emptied at the start
local notice_store = module:open_store("mail1_notices"); -- by user: { time, stamp, to = { [jid] = true } }

local all_stores = { key_store, topic_key_store, private_store, meta_store, index_store, settings_store, member_store, left_store, old_author_store, notice_store, account_store, report_store, held_store };

local function must(what, ok, err)
	if not ok then error("Could not store "..what..": "..tostring(err)); end
end

local function read(store, username)
	local data, err = store:get(username);
	if err then error("Could not read the mail data of "..username..": "..tostring(err)); end
	return data;
end

-- Whether mail is turned on (section 6.3). Accounts that had a mail key before this could be told have it.
local function is_enabled(username)
	local data = read(account_store, username);
	if data then return data.enabled; end
	return read(key_store, username) ~= nil;
end

module:hook("account-disco-info", function (event)
	local reply = event.reply or event.stanza;
	local username = jid_split(reply.attr.from);
	if username and is_enabled(username) then reply:tag("feature", { var = xmlns_mail }):up(); end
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

-- Tells all clients that have shown a sign of knowing mail or of being available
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

-- The mail key (section 6) ------------------------------------------------------------------

local note_private, forget_all_keys; -- defined below

local function get_mail_key(_, username)
	local data = read(key_store, username);
	if not data then return elem("mail-key"); end
	return elem("mail-key", { id = data.id }):text(data.backup);
end

-- For mod_recovery_code
module:hook("recovery-backups", function (event)
	local data = read(key_store, event.username);
	event.backups[xmlns_mail] = data and data.backup or false;
end);

local function set_mail_key(el, username, origin)
	local id, backup, replace = el.attr.id, mail.decode(el:get_text()), el.attr.replace;
	if not mail.is_id(id) then error(bad("Invalid 'id'")); end
	-- Nonce, tag, and ID and key once or twice. Longer ones leave room for other ways to encrypt it.
	if not backup or #backup < 76 or #backup > 1024 then error(bad("Invalid backup of the key")); end
	if replace and replace ~= "stolen" and replace ~= "lost" then error(bad("Invalid 'replace'")); end
	local data = read(key_store, username);
	local changed = data ~= nil and data.id ~= id;
	if changed and (not replace or replace == "stolen" and el.attr.previous ~= data.id) then
		error(mkerr("cancel", "conflict", nil, "The account has another mail key"));
	end
	must("the mail key of "..username, key_store:set(username, { id = id, backup = base64.encode(backup) }));
	module:fire_event("recovery-backup-changed", { username = username, origin = origin });
	if changed then
		module:log("info", "%s has a new mail key (%s)", username, replace);
		tell_sessions(username, elem("mail-key", { id = id }), origin);
		if replace == "lost" then
			forget_all_keys(username);
		end
	end
	return true;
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
--   kind = "entry": topic, id, time, size, side, prev, first (nothing before it is missing), key (name of
--                   the topic key of its letter), missing (it has no letter), backup (it is kept)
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

local function key_name(gid, epoch) return gid.." "..int(epoch); end

-- Name of an entry in the store, and as the owner of files
local function item_key(username, topic, id)
	return username.."/"..hashes.sha1(topic, true):sub(1, 20).."/"..mail.to_hex(id);
end

local function get_box(username)
	local box = boxes[username];
	if not box then
		local meta = read(meta_store, username) or {};
		box = { username = username, cursor = meta.cursor or 0, fetched = meta.fetched or 0, purged = meta.purged or 0, items = {}, by_name = {}, list = {}, used = 0, epochs = {}, keys = read(topic_key_store, username) or {}, last_key = 0, key_count = 0 };
		for _, key in pairs(box.keys) do box.last_key, box.key_count = math.max(box.last_key, key.n), box.key_count + 1; end
		for key, item in pairs(read(index_store, username) or {}) do
			local cursor = tonumber(key);
			box.items[cursor] = item;
			box.list[#box.list+1] = cursor;
			box.cursor = math.max(box.cursor, cursor);
			local name = name_of_item(item);
			if name then box.by_name[name] = cursor; end
			if item.backup then box.used = box.used + item.size; end
			if item.key then box.epochs[item.key] = (box.epochs[item.key] or 0) + 1; end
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
	if item.key then box.epochs[item.key] = box.epochs[item.key] > 1 and box.epochs[item.key] - 1 or nil; end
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
	if item.key then box.epochs[item.key] = (box.epochs[item.key] or 0) + 1; end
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

-- Stored topic keys (section 6.4) ------------------------------------------------------------

local function drop_key(box, name)
	if not box.keys[name] then return; end
	topic_key_map:set(box.username, name, nil);
	box.keys[name], box.key_count = nil, box.key_count - 1;
end

-- Everything that only the lost mail key could open
function forget_all_keys(username)
	local box = get_box(username);
	must("the topic keys of "..username, topic_key_store:set(username, nil));
	box.keys, box.key_count = {}, 0;
	must("the private data of "..username, private_store:set(username, nil));
	if box.by_name.private then unlist(box, box.by_name.private); end
end

-- Reads a <topic-key/>. 'topic', 'side' and 'mail_key' are used where it doesn't have them itself.
local function parse_topic_key(el, topic, side, mail_key)
	local gid, epoch, key = mail.canonical(el.attr["group-id"]), tonumber(el.attr.epoch), mail.decode(el:get_text());
	topic, side, mail_key = el.attr.topic or topic, el.attr.side or side, el.attr["mail-key"] or mail_key;
	if not topic or not mail.is_account(topic) or side and not mail.is_side(side) or not gid or #gid > 344 or not epoch or epoch % 1 ~= 0
	or epoch < 0 or not key or #key ~= 40 or not mail.is_id(mail_key) then
		error(bad("Invalid <topic-key/>"));
	end
	return key_name(gid, epoch), { topic = topic, side = side, id = mail_key, key = base64.encode(key) }, mail.bool(el.attr.replace);
end

local function set_topic_key(box, name, key, replace)
	local known = box.keys[name];
	-- All devices derive the same key
	if known and known.id == key.id and not replace then return; end
	if not known and box.key_count >= max_topic_keys then error(mkerr("wait", "resource-constraint", nil, "Too many topic keys")); end
	key.n, key.time = box.last_key + 1, now();
	must("a topic key of "..box.username, topic_key_map:set(box.username, name, key));
	box.last_key = key.n;
	if not known then box.key_count = box.key_count + 1; end
	box.keys[name] = key;
end

local function check_mail_key(username, id)
	local data = read(key_store, username);
	if not data or data.id ~= id then error(mkerr("cancel", "conflict", nil, "This is not the current mail key")); end
end

local function set_topic_keys(el, username)
	local list = {};
	for i, key_el in ipairs(each(el, "topic-key")) do
		local name, key, replace = parse_topic_key(key_el, nil, el.attr.side, el.attr["mail-key"]);
		check_mail_key(username, key.id);
		list[i] = { name, key, replace };
	end
	if not list[1] or #list > 1000 then error(bad("Between 1 and 1000 keys")); end
	local box = get_box(username);
	for _, item in ipairs(list) do set_topic_key(box, item[1], item[2], item[3]); end
	return true;
end

local function topic_key_element(name, key)
	local gid, epoch = name:match("^(%S+) (%d+)$");
	return st.stanza("topic-key", { ["group-id"] = gid, epoch = epoch, ["mail-key"] = key.id }):text(key.key);
end

local function get_topic_keys(el, username)
	local box = get_box(username);
	local after = tonumber(el.attr.after) or 0;
	local max = math.min(tonumber(el.attr.max) or max_page_keys, max_page_keys);
	local list = {};
	for name, key in pairs(box.keys) do
		if key.n > after then list[#list+1] = name; end
	end
	table.sort(list, function (a, b) return box.keys[a].n < box.keys[b].n; end);
	local reply, cursor = elem("topic-keys"), after;
	for i = 1, math.min(#list, max) do
		local key = box.keys[list[i]];
		local key_el = topic_key_element(list[i], key);
		key_el.attr.topic, key_el.attr.side, cursor = key.topic, key.side, key.n;
		reply:add_child(key_el);
	end
	reply.attr.cursor = int(cursor);
	if #list <= max then reply.attr.complete = "true"; end
	return reply;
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
local function store_entry(username, topic, entry, held, backup, report)
	local record, me = entry.record, username.."@"..host;
	local key = item_key(username, topic, entry.id);
	must("an entry for "..username, item_store:set(key, {
		record = entry.raw, data = held.data, files = held.files, group = held.group;
	}));
	mail.keep(held, key);
	local first = not record.previous or record.number == 1 and (mail.change_of(record, "start") ~= nil);
	for _, member in ipairs(record.members) do
		if member.jid == me and member.since == record.part and record.number == 1 then first = true; end
	end
	add(get_box(username), {
		kind = "entry", topic = topic, id = entry.id, author = record.data and record.author ~= me and record.author or nil, side = record.side, time = now(), size = size_of(entry), prev = record.previous;
		key = record.data and record.group and record.epoch and key_name(record.group, record.epoch) or nil;
		first = first or nil, missing = record.data and not held.data or nil, backup = backup or nil;
		-- Whether the topic is still to be told that it was delivered (section 9.5)
		report = report and record.data ~= nil and held.data ~= nil and record.author ~= me or nil;
	});
end

-- Drops an entry for good. The key of its epoch goes with the last one, unless the entry is only replaced.
local function drop(box, cursor, replaced)
	local item = box.items[cursor];
	unlist(box, cursor);
	if item.kind == "entry" then
		local key = item_key(box.username, item.topic, item.id);
		local stored = item_store:get(key);
		if stored then mail.release_all(stored, key); end
		item_store:set(key, nil);
		if item.key and not box.epochs[item.key] and not replaced then drop_key(box, item.key); end
	end
end

-- Whether the account has this entry already, with everything that this copy of it has
local function has_entry(username, topic, entry)
	local box = get_box(username);
	local item = box.items[box.by_name[name_of(topic, entry.id)]];
	if not item or item.missing and entry.data then return false; end
	return item_store:get(item_key(username, topic, entry.id)) ~= nil;
end

-- Reporting delivery (section 9.5) ---------------------------------------------------------

local reports = {}; -- { [username] = { [key] = { sending, tries } } }: what is waiting to be sent

local function send_report(username, key)
	local report = report_map:get(username, key);
	local waiting = reports[username] or {};
	local task = waiting[key] or { tries = 0 };
	reports[username], waiting[key] = waiting, task;
	if not report then waiting[key] = nil; return; end
	if task.sending then return; end
	task.sending, task.tries = true, task.tries + 1;

	local el, sent = elem("delivered", { entry = report.entry }), {};
	for id in pairs(report.missing or {}) do
		el:tag("missing", { entry = id }):up();
		sent[#sent+1] = id;
	end
	local entry = report.entry;
	local function finished()
		task.sending, task.tries = nil, 0;
		local current = report_map:get(username, key);
		if not current then waiting[key] = nil; return; end
		for _, id in ipairs(sent) do
			if current.missing then current.missing[id] = nil; end
		end
		if current.entry == entry then current.entry = nil; end
		if current.missing and not next(current.missing) then current.missing = nil; end
		if not current.entry and not current.missing then
			waiting[key] = nil;
			report_map:set(username, key, nil);
		else
			report_map:set(username, key, current);
			send_report(username, key);
		end
	end
	mail.send_iq("set", username.."@"..host, report.topic, el):next(finished, function (e)
		task.sending = nil;
		-- Only an error of the type 'wait', or no reply at all, is worth another try
		if type(e) == "table" and e.type and e.type ~= "wait" or now() - report.time > 7 * 86400 then
			waiting[key] = nil;
			report_map:set(username, key, nil);
		elseif task.tries < 5 then
			module:add_timer(mail.backoff(task.tries), function ()
				if waiting[key] == task then send_report(username, key); end
			end);
		end
	end):catch(function (e) module:log("error", "Reporting delivery to %s: %s", report.topic, e); end);
end

local function add_report(username, item, missing)
	local key = item.topic.." "..(item.side or "");
	local report = report_map:get(username, key) or { topic = item.topic };
	report.time = now();
	if missing then
		report.missing = report.missing or {};
		report.missing[item.id] = true;
	else
		report.entry = item.id;
	end
	must("a delivery report of "..username, report_map:set(username, key, report));
	return key;
end

-- A device has confirmed everything up to 'after'. Only devices that were active when an entry arrived count,
-- as others usually can't decrypt it.
local function note_delivered(box, origin, after)
	local username = box.username;
	local added = origin.mls_device and module:fire_event("mls-active-device", { username = username, device = origin.mls_device });
	local held, keys = held_store:get(username) or {}, {};
	for _, cursor in ipairs(box.list) do
		local item = box.items[cursor];
		if item.kind == "entry" and item.report then
			if added and cursor <= after and item.time >= added and item.report ~= "confirmed" then
				item.report = "confirmed";
				save_item(box, cursor);
			end
			if item.report == "confirmed" and not held[item.topic] then
				keys[add_report(username, item)] = true; -- the latest of each thread remains
				item.report = nil;
				save_item(box, cursor);
			end
		end
	end
	for key in pairs(keys) do send_report(username, key); end
end

local function get_mailbox(el, username, origin)
	local box = get_box(username);
	for _, child in ipairs(el.tags) do
		if child.name == "hold" or child.name == "release" then
			local topic = child.attr.topic;
			if not topic or not mail.is_account(topic) then error(bad("Invalid 'topic'")); end
			must("a held topic of "..username, held_map:set(username, topic, child.name == "hold" or nil));
		end
	end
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
	-- 'after' is 0 here if it was missing or not from this mailbox
	note_delivered(box, origin, after);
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
					el_item = mail.entry_element(stored, key);
					el_item.attr.topic = item.topic;
					local topic_key = item.key and box.keys[item.key];
					if topic_key then el_item:add_child(topic_key_element(item.key, topic_key)); end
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

-- The entries that the user's copy of a topic refers to, but lacks, and the topic keys that its letters need
local function missing_entries(box, topic)
	local el = elem("kept", { ["backup-limit"] = int(backup_limit), ["backup-used"] = int(box.used) });
	local listed, keys = {}, {};
	local function list(id)
		if not listed[id] then el:tag("missing", { entry = id }):up(); end
		listed[id] = true;
	end
	for _, cursor in ipairs(box.list) do
		local item = box.items[cursor];
		if item.kind == "entry" and item.topic == topic then
			if item.missing then list(item.id); end
			if item.prev and not item.first and not box.by_name[name_of(topic, item.prev)] then list(item.prev); end
			if item.key and not item.missing and not box.keys[item.key] and not listed[item.key] then
				listed[item.key] = true;
				keys[#keys+1] = item;
			end
		end
	end
	for _, item in ipairs(keys) do
		local gid, epoch = item.key:match("^(%S+) (%d+)$");
		el:tag("missing-key", { ["group-id"] = gid, epoch = epoch, side = item.side }):up();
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
		if not mail.is_complete(entry) or entry.record.topic ~= topic then error(bad("The letter or a file is missing, or it is of another topic")); end
		entry.group = {}; -- nobody needs these any more
		if entry.topic_key then
			local name, key, replace = parse_topic_key(entry.topic_key, topic, entry.record.side);
			if not entry.record.epoch or name ~= key_name(entry.record.group, entry.record.epoch) then error(bad("The topic key is of another epoch")); end
			check_mail_key(username, key.id);
			entry.store_key = function () set_topic_key(get_box(username), name, key, replace); end;
		end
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
				if not has_entry(username, topic, entry) then return false; end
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
			if entry.store_key then entry.store_key(); end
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
	member_map:set(username, topic, nil);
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

local throttles = cache.new(20000);
local function within_limit(name, rate, period)
	local t = throttles:get(name);
	if not t then
		t = throttle.create(rate, period);
		throttles:set(name, t);
	end
	return t:poll(1);
end

-- Invitations and topics that arrive are counted separately, as one normally leads to the other
local function is_too_much(username, author, kind)
	local roster = rostermanager.load_roster(username, host);
	if author == username.."@"..host or roster and roster[author] or within_limit(kind.." "..username, stranger_topics_per_day, 86400) then return false; end
	module:log("info", "Refused a topic from %s for %s: too many from strangers", author, username);
	return true;
end

-- A topic asks for KeyPackages of a user whom somebody adds, or of new devices of a member (section 8.3.2)
local invited = cache.new(20000);
local function invitation(el, stanza)
	local username, topic, author = jid_split(stanza.attr.to), stanza.attr.from, el.attr.author;
	local claim = el:get_child("claim", xmlns_mls);
	if not mail.is_account(topic) or not claim or author and not mail.is_account(author) then error(bad("Invalid <invitation/>")); end
	local left = left_map:get(username, topic);
	if not is_enabled(username) or left and (left.block or not author) then error(unknown()); end
	if author then
		if has_blocked(username, author) then error(unknown()); end
		local name = username.." "..topic.." "..author;
		if not invited:get(name) then
			if is_too_much(username, author, "invitation") then error(unknown()); end
			invited:set(name, true);
		end
		if author ~= username.."@"..host and not within_limit("author "..username.." "..author, invitations_per_hour, 3600) then
			error(mkerr("wait", "resource-constraint"));
		end
	elseif not member_map:get(username, topic) then
		error(unknown());
	end
	if not within_limit("topic "..username.." "..topic, invitations_per_hour, 3600) then error(mkerr("wait", "resource-constraint")); end
	local _, service = jid_split(topic);
	return module:fire_event("mls-claim-packages", { username = username, service = service, claim = claim }) or error("mod_mls doesn't answer");
end

-- Fails if the user doesn't want this. Returns what has to be done once the entry is stored.
local function check_delivery(username, topic, record)
	local me = username.."@"..host;
	local start = mail.change_of(record, "start");
	local added, departure = mail.change_of(record, "add", me), mail.change_of(record, "left", me);
	local left = left_map:get(username, topic);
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
	-- For somebody who was added later, the beginning is one of the earlier letters
	if start and not record.side and record.author and mail.has_member(record, me) and has_blocked(username, record.author) then error(refused()); end
	return function () end;
end

-- Remembers the topics that a user is a member of, as mail is deleted much earlier
local function note_member(username, topic, record)
	if record.side then return; end
	local me = username.."@"..host;
	local since = member_map:get(username, topic);
	if mail.has_member(record, me) then
		if not since or since < record.received and mail.change_of(record, "add", me) then member_map:set(username, topic, record.received); end
	elseif since and since <= record.received and (mail.change_of(record, "remove", me) or mail.change_of(record, "left", me)) then
		member_map:set(username, topic, nil);
	end
end

local arriving = {}; -- entries whose files are being fetched

local function deliver(el, stanza)
	local username, topic = jid_split(stanza.attr.to), stanza.attr.from;
	if not mail.is_account(topic) then error(refused()); end
	if not is_enabled(username) then error(unknown()); end
	local work = promise.resolve();
	for _, entry_el in ipairs(each(el, "entry")) do
		local entry = mail.parse_entry(entry_el);
		local record = entry.record;
		if record.topic ~= topic then error(bad("The record is of another topic")); end
		work = work:next(function ()
			check_delivery(username, topic, record);
			if has_entry(username, topic, entry) then return; end
			local me = username.."@"..host;
			if record.author and not record.side and mail.has_member(record, me) and (mail.change_of(record, "start") or mail.change_of(record, "add", me))
			and is_too_much(username, record.author, "topic") then
				error(refused());
			end
			local name = username.." "..topic.." "..entry.id;
			if arriving[name] then return arriving[name]; end
			local arrival = mail.collect(entry.data, entry.files, max_letter, max_file, entry.group):next(function (held)
				local ok, after = pcall(check_delivery, username, topic, record);
				if not ok then
					mail.drop(held);
					error(after);
				end
				local settings, box, backup = get_settings(username, topic), get_box(username), false;
				-- A copy without a letter that is replaced now
				local old = box.by_name[name_of(topic, entry.id)];
				if old then drop(box, old, true); end
				if settings.keep == "yes" or settings.keep == "partial" then
					backup = box.used + size_of(entry) <= backup_limit;
					if not backup and settings.keep == "yes" then
						settings.keep = "partial";
						set_settings(username, topic, settings);
					end
				end
				store_entry(username, topic, entry, held, backup, true);
				note_member(username, topic, record);
				after();
				announce(username, box, settings.muted or record.author == me);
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

-- The authors of the letters that are still in the mailbox. No list of them is kept.
local function authors_of_mailbox(username)
	local authors = {};
	for _, item in pairs(get_box(username).items) do
		if item.kind == "entry" and item.author and mail.is_account(item.author) then authors[item.author] = true; end
	end
	return authors;
end

local function notify_authors(username)
	local last = notice_store:get(username);
	if last and now() - last.time < 86400 then return; end -- at most one a day
	local to = {};
	for jid in pairs(authors_of_mailbox(username)) do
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
	if not is_enabled(username) then error(unknown()); end
	local box = get_box(username);
	for _, item in pairs(box.items) do
		if item.kind == "lost" and item.account == account and now() - item.time < 86400 then return true; end
	end
	add(box, { kind = "lost", account = account, stamp = datetime.datetime(datetime.parse(stamp)), time = now() });
	announce(username, box);
	return true;
end

local function get_account(_, username)
	return elem("account", { enabled = is_enabled(username) and "true" or "false" });
end

local function set_account(el, username)
	local enabled, lost = el.attr.enabled, el.attr.lost;
	if enabled ~= "true" and enabled ~= "false" then error(bad("Invalid 'enabled'")); end
	if lost and lost ~= "true" then error(bad("Invalid 'lost'")); end
	local data = read(account_store, username) or {};
	if lost then
		-- Only once for each new identity key, and only soon after it
		local reset = module:fire_event("mls-identity-reset", { username = username });
		if not reset or now() - reset > 30 * 86400 or data.lost == reset then
			error(mkerr("cancel", "not-allowed", nil, "There is no new identity key to announce"));
		end
		data.lost = reset;
		notify_authors(username);
	end
	data.enabled = enabled == "true";
	must("the mail account of "..username, account_store:set(username, data));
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

-- Requests ------------------------------------------------------------------------------------------------------

local own = {
	["get:mail-key"] = get_mail_key, ["set:mail-key"] = set_mail_key;
	["get:topic-keys"] = get_topic_keys, ["set:topic-keys"] = set_topic_keys;
	["get:private"] = get_private, ["set:private"] = set_private;
	["get:mailbox"] = get_mailbox, ["get:storage"] = get_storage;
	["set:topic"] = set_topic, ["set:store"] = set_store, ["set:leave"] = set_leave;
	["get:account"] = get_account, ["set:account"] = set_account;
};
for name, f in pairs(own) do
	local iq_type, el_name = name:match("^(%a+):(.+)$");
	module:hook("iq-"..iq_type.."/self/"..xmlns_mail..":"..el_name, mail.handler(function (el, _, origin)
		origin.uses_mail = true;
		return f(el, origin.username, origin);
	end));
end

module:hook("iq/bare", function (event)
	local stanza = event.stanza;
	local el = stanza.tags[1];
	if (stanza.attr.type ~= "get" and stanza.attr.type ~= "set") or not el or el.attr.xmlns ~= xmlns_mail then return; end
	local name = stanza.attr.type..":"..el.name;
	if name == "set:invitation" then
		return mail.handler(invitation)(event);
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
			local keys = {};
			for _, cursor in ipairs(old) do
				local item = box.items[cursor];
				-- No device has had it: the author should know
				if item.kind == "entry" and item.report == true then keys[add_report(username, item, true)] = true; end
				drop(box, cursor);
			end
			for key in pairs(keys) do send_report(username, key); end
			module:log("debug", "Deleted %d old entries of %s", #old, username);
		end
	end
	-- Keys of letters that have never arrived
	for _, username in ipairs(users_of(topic_key_store)) do
		local box, old = get_box(username), {};
		for name, key in pairs(box.keys) do
			if not box.epochs[name] and now() - key.time > math.max(retention_days, delivery_days) * 86400 then old[#old+1] = name; end
		end
		for _, name in ipairs(old) do drop_key(box, name); end
	end
end);

module:hourly("Repeat mail departures and notices", function ()
	for _, task in pairs(leaving) do send_leave(task.username, task.topic); end
	for username in pairs(notices) do send_notices(username); end
	for username, waiting in pairs(reports) do
		for key, task in pairs(waiting) do
			task.tries = 0;
			send_report(username, key);
		end
	end
end);

module:add_timer(module:get_option_number("mail_startup_delay", 10), function ()
	for _, username in ipairs(users_of(old_author_store)) do old_author_store:set(username, nil); end
	for _, username in ipairs(users_of(left_store)) do
		for topic, left in pairs(left_store:get(username) or {}) do
			if left.pending then send_leave(username, topic); end
		end
	end
	for _, username in ipairs(users_of(notice_store)) do send_notices(username); end
	for _, username in ipairs(users_of(report_store)) do
		for key in pairs(report_store:get(username) or {}) do send_report(username, key); end
	end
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
	boxes[username], notices[username], reports[username] = nil, nil, nil;
	recent:set(username, nil);
	for _, store in ipairs(all_stores) do store:set(username, nil); end
end);
