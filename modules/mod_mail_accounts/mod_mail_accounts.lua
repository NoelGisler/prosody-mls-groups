-- Mail Topics (urn:xmpp:mail-topics:1), the user's own server
--
-- Holds letters until the devices of its users have them, reports their delivery, leaves topics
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

local retention_days = module:get_option_number("mail_retention_days", 60);
local unfetched = module:get_option_string("mail_unfetched", "keep"); -- or "delete"
-- What one account may have waiting, 0 for no limit. Only with mail_unfetched = "keep".
local storage_limit = module:get_option_number("mail_storage_limit", 0);
local max_letter = module:get_option_number("mail_max_letter", 4 * 1024 * 1024);
local max_file = module:get_option_number("mail_max_file", 100 * 1024 * 1024);
local stranger_topics_per_day = module:get_option_number("mail_stranger_topics_per_day", 30); -- all strangers together
local topics_per_author = module:get_option_number("mail_stranger_topics_per_author", 10);
local topics_per_server = module:get_option_number("mail_stranger_topics_per_server", 20);
local invitations_per_hour = module:get_option_number("mail_invitations_per_hour", 60); -- by one author, or for one topic
local repeat_days = 35; -- how long departures and notices are repeated, at least 30 days
local max_page, max_page_bytes, max_page_keys = 100, 400000, 500;

if unfetched ~= "keep" and unfetched ~= "delete" then error("mail_unfetched has to be \"keep\" or \"delete\""); end
if retention_days < 30 then module:log("warn", "mail_retention_days is shorter than the 30 days that the draft requires"); end

-- Earlier versions also kept the mail key, topic keys, private data, settings and kept topics of their
-- users. None of this can be written any more. It stays until the account is deleted, and the keys and
-- private data can still be read, as some of it may exist nowhere else.
local key_store = module:open_store("mail1_keys"); -- { id, backup }
local topic_key_store = module:open_store("mail1_topic_keys"); -- by user: { ["group-id epoch"] = { topic, side, id (of the mail key), key, n (order of storing), time } }
local private_store = module:open_store("mail1_private"); -- { version, data }
-- cursor (the last one), purged (the last one that was deleted), fetched (the last one that some device
-- has confirmed), devices = { [ID] = the last cursor it has confirmed }, reset (of the identity key)
local meta_store = module:open_store("mail1_mailbox");
local index_store = module:open_store("mail1_index"); -- by user: { [cursor] = what is described below }
local index_map = module:open_store("mail1_index", "map");
local item_store = module:open_store("mail1_items"); -- by "user/hash of the topic/ID of the entry"
local settings_store = module:open_store("mail1_settings"); -- of earlier versions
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

-- The mailbox (section 9.2) -------------------------------------------------------------
--
-- The index has a description for each cursor:
--   kind = "entry": topic, id, time, size, side, prev, first, key (name of the topic key of its letter, only
--                   of earlier versions), missing (it has no letter), fleeting (deleted once all devices
--                   have it), backup (kept by an earlier version, never deleted)
--   kind = "lost":  account, stamp, time
-- Entries of the kinds "topic" and "private" are from earlier versions and are not given out.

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

-- What an item counts towards mail_storage_limit
local function waiting_size(item) return item.kind == "entry" and not item.backup and item.size or 0; end

local function get_box(username)
	local box = boxes[username];
	if not box then
		local meta = read(meta_store, username) or {};
		box = { username = username, cursor = meta.cursor or 0, fetched = meta.fetched or 0, purged = meta.purged or 0, devices = meta.devices or {}, reset = meta.reset, items = {}, by_name = {}, list = {}, used = 0, epochs = {}, keys = read(topic_key_store, username) or {} };
		for key, item in pairs(read(index_store, username) or {}) do
			local cursor = tonumber(key);
			box.items[cursor] = item;
			box.list[#box.list+1] = cursor;
			box.cursor = math.max(box.cursor, cursor);
			local name = name_of_item(item);
			if name then box.by_name[name] = cursor; end
			box.used = box.used + waiting_size(item);
			if item.key then box.epochs[item.key] = (box.epochs[item.key] or 0) + 1; end
		end
		table.sort(box.list);
		boxes[username] = box;
	end
	recent:set(username, box);
	return box;
end

local function save_meta(box)
	must("the mailbox of "..box.username, meta_store:set(box.username, { cursor = box.cursor, fetched = box.fetched, purged = box.purged, devices = box.devices, reset = box.reset }));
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
	box.used = box.used - waiting_size(item);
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
	box.used = box.used + waiting_size(item);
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

-- What earlier versions have stored (read only) ------------------------------------------------

-- The answer of a server that doesn't know the request
local function not_kept() return mkerr("cancel", "service-unavailable"); end

local function get_mail_key(_, username)
	local data = read(key_store, username);
	if not data then error(not_kept()); end
	return elem("mail-key", { id = data.id }):text(data.backup);
end

-- For mod_recovery_code: mail has nothing to back up with the code any more
module:hook("recovery-backups", function (event)
	event.backups[xmlns_mail] = false;
end);

local function get_private(_, username)
	local data = read(private_store, username);
	if not data then error(not_kept()); end
	return elem("private", { version = int(data.version) }):text(data.data);
end

local function topic_key_element(name, key)
	local gid, epoch = name:match("^(%S+) (%d+)$");
	return st.stanza("topic-key", { ["group-id"] = gid, epoch = epoch, ["mail-key"] = key.id }):text(key.key);
end

local function get_topic_keys(el, username)
	if not read(key_store, username) then error(not_kept()); end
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

local function size_of(entry)
	local size = #entry.raw + 200;
	if entry.data then size = size + entry.data.size; end
	for _, file in ipairs(entry.files) do size = size + file.size; end
	return size;
end

-- Stores an entry whose letter and files were collected in 'held'
local function store_entry(username, topic, entry, held)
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
		first = first or nil, missing = record.data and not held.data or nil, fleeting = true;
		-- Whether the topic is still to be told that it was delivered (section 9.5)
		report = record.data ~= nil and held.data ~= nil and record.author ~= me or nil;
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
		if item.key and not box.epochs[item.key] and not replaced and box.keys[item.key] then
			module:open_store("mail1_topic_keys", "map"):set(box.username, item.key, nil);
			box.keys[item.key] = nil;
		end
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
	-- A held topic is told once it is released
	if not report or held_map:get(username, report.topic) then
		if not task.sending then waiting[key] = nil; end
		return;
	end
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
	local added = module:fire_event("mls-active-device", { username = username, device = origin.mls_device });
	if not added then return; end
	local keys = {};
	for _, cursor in ipairs(box.list) do
		local item = box.items[cursor];
		if item.kind == "entry" and item.report and ((cursor <= after and item.time >= added) or item.report == "confirmed") then
			keys[add_report(username, item)] = true; -- the latest of each thread remains
			item.report = nil;
			save_item(box, cursor);
		end
	end
	for key in pairs(keys) do send_report(username, key); end
end

-- After a new identity key, confirmations by the earlier devices no longer count (section 9.3)
local function check_reset(box)
	local reset = module:fire_event("mls-identity-reset", { username = box.username });
	if reset == box.reset then return; end
	for device in pairs(box.devices) do box.devices[device] = 0; end
	box.reset, box.fetched = reset, 0;
	save_meta(box);
end

-- Deletes entries for good, and lets their topics know of letters that no device has had
local function delete_entries(box, cursors)
	if not cursors[1] then return; end
	local username, keys = box.username, {};
	box.purged = math.max(box.purged, cursors[#cursors]);
	save_meta(box);
	for _, cursor in ipairs(cursors) do
		local item = box.items[cursor];
		if item.kind == "entry" and item.report == true then keys[add_report(username, item, true)] = true; end
		drop(box, cursor);
	end
	for key in pairs(keys) do send_report(username, key); end
	module:log("debug", "Deleted %d entries of %s", #cursors, username);
end

-- Deletes what all devices have (section 9.3): confirmed by some device, and by every device that has
-- used the mailbox, was active when the entry arrived and still is
local function delete_delivered(box)
	check_reset(box);
	local active = {};
	for device, after in pairs(box.devices) do
		local added = module:fire_event("mls-active-device", { username = box.username, device = device });
		if added then active[#active+1] = { added = added, after = after }; end
	end
	local done = {};
	for _, cursor in ipairs(box.list) do
		local item = box.items[cursor];
		if cursor > box.fetched then break; end
		if item.kind == "entry" and item.fleeting then
			local everyone = true;
			for _, device in ipairs(active) do
				if device.added <= item.time and device.after < cursor then everyone = false; break; end
			end
			if everyone then done[#done+1] = cursor; end
		end
	end
	delete_entries(box, done);
end

local function get_mailbox(el, username, origin)
	local device = origin.mls_device;
	if not device then error(mkerr("cancel", "not-allowed", nil, "Name the device first")); end
	local status = module:fire_event("mls-device-status", { username = username, device = device });
	if not status or status == "dormant" then error(mkerr("cancel", "not-allowed", nil, "The device is no longer in use")); end
	local box = get_box(username);
	for _, child in ipairs(el.tags) do
		if child.name == "hold" or child.name == "release" then
			local topic = child.attr.topic;
			if not topic or not mail.is_account(topic) then error(bad("Invalid 'topic'")); end
			must("a held topic of "..username, held_map:set(username, topic, child.name == "hold" or nil));
			if child.name == "release" then
				for key, report in pairs(report_store:get(username) or {}) do
					if report.topic == topic then
						report.time = now();
						report_map:set(username, key, report);
						send_report(username, key);
					end
				end
			end
		end
	end
	check_reset(box);
	local reply = elem("mailbox");
	local after = 0;
	if el.attr.after then
		after = tonumber(el.attr.after);
		if not after or after % 1 ~= 0 or after < 0 or after > box.cursor then
			-- Not from this mailbox, for example because the server was restored from a copy
			after, reply.attr.gap = 0, "true";
		elseif after < box.purged then
			reply.attr.gap = "true";
		end
	end
	-- 'after' is 0 here if it was missing or not from this mailbox. The device is remembered either way.
	box.devices[device] = math.max(box.devices[device] or 0, after);
	if module:fire_event("mls-active-device", { username = username, device = device }) then
		box.fetched = math.max(box.fetched, after);
	end
	save_meta(box);
	note_delivered(box, origin, after);
	delete_delivered(box);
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
			elseif item.kind == "lost" then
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

local function get_storage()
	return elem("storage", { retention = int(math.floor(retention_days)), unfetched = unfetched });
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

-- Invitations and topics that arrive are counted separately, as one normally leads to the other.
-- Strangers are limited by author, by their server, and all together.
local function is_too_much(username, author, kind)
	local roster = rostermanager.load_roster(username, host);
	local _, server = jid_split(author);
	if author == username.."@"..host or roster and roster[author]
	or within_limit(kind.." by "..username.." "..author, topics_per_author, 86400)
	and within_limit(kind.." of "..username.." "..server, topics_per_server, 86400)
	and within_limit(kind.." "..username, stranger_topics_per_day, 86400) then return false; end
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
				local box = get_box(username);
				if storage_limit > 0 and unfetched == "keep" and box.used + size_of(entry) > storage_limit then
					mail.drop(held);
					error(mkerr("wait", "resource-constraint", nil, "The mailbox is full"));
				end
				-- A copy without a letter that is replaced now
				local old = box.by_name[name_of(topic, entry.id)];
				if old then drop(box, old, true); end
				store_entry(username, topic, entry, held);
				note_member(username, topic, record);
				after();
				announce(username, box, record.author == me);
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
	["get:mail-key"] = get_mail_key, ["get:topic-keys"] = get_topic_keys, ["get:private"] = get_private;
	["get:mailbox"] = get_mailbox, ["get:storage"] = get_storage, ["set:leave"] = set_leave;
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
		delete_delivered(box); -- a device may have been removed or become dormant
		for _, cursor in ipairs(box.list) do
			local item = box.items[cursor];
			if (item.kind == "entry" or item.kind == "lost") and not item.backup and now() - item.time > retention_days * 86400
			and (unfetched == "delete" or cursor <= box.fetched) then
				old[#old+1] = cursor;
			end
		end
		delete_entries(box, old);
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
