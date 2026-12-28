-- Mail Topics (urn:xmpp:mail-topics:0), mail service
--
--   Component "mail.example.org" "mail_service"
--
-- Hosts the topics: puts the letters in order, signs a record of each one, delivers
-- them to the accounts, and lets members bring back what has been deleted.
-- It can't read letters.

local st = require "util.stanza";
local promise = require "util.promise";
local jid_bare = require "util.jid".bare;
local jid_split = require "util.jid".split;
local cache = require "util.cache";
local throttle = require "util.throttle";
local datetime = require "util.datetime";
local base64 = require "util.encodings".base64;
local now = os.time;

if module:get_host_type() ~= "component" then
	error("mod_mail_service is a component: Component \"mail.example.org\" \"mail_service\"");
end

local host = module.host;
local mail = module:require "mod_mail_service/mail_common";
local xmlns_mail, mkerr, bad, unknown = mail.xmlns, mail.error, mail.bad, mail.unknown;
local child, each, int, sha256, to_hex, elem = mail.child, mail.each, mail.int, mail.sha256, mail.to_hex, mail.el;

module:depends("disco");
module:add_identity("collaboration", "mail-topics", module:get_option_string("name", "Mail"));
module:add_feature(xmlns_mail);
mail.serve_blobs("/mail-topics");

local restrict_creation = module:get_option("mail_service_restrict_creation", "local"); -- "local", true (admins) or false
local retention_days = module:get_option_number("mail_service_retention_days", 180);
local delivery_days = module:get_option_number("mail_service_delivery_days", 30);
local max_letter = module:get_option_number("mail_service_max_letter", 1024 * 1024);
local max_file = module:get_option_number("mail_service_max_file", 25 * 1024 * 1024);
local max_files = module:get_option_number("mail_service_max_files", 50);
local max_members = module:get_option_number("mail_service_max_members", 200);
local letters_per_minute = module:get_option_number("mail_service_letters_per_minute", 60);
local topics_per_hour = module:get_option_number("mail_service_topics_per_hour", 200);
local deliver_timeout = module:get_option_number("mail_service_deliver_timeout", 180);
local max_page, max_page_bytes = 100, 200000;

if retention_days < 90 then module:log("warn", "mail_service_retention_days is below the 90 days that Mail Topics recommends"); end
if delivery_days < 14 then module:log("warn", "mail_service_delivery_days is below the 14 days that Mail Topics requires"); end

local states = module:open_store("mail_topics"); -- by localpart
local entry_store = module:open_store("mail_entries"); -- by "localpart/ID of the entry in hexadecimal"
local lines = module:open_store("mail_lines"); -- by localpart: { main = ID, sides = { [side] = ID } }, of what was deleted
local key_store = module:open_store("mail_service_keys");

-- The key of the service ---------------------------------------------------------

local native = mail.load_native();
local keys = mail.load_keys(native, key_store); -- { { secret, certificate, fingerprint }, ... }, the current one first

local function is_own_signature(data, signature)
	for _, key in ipairs(keys) do
		if native.verify(key.certificate, data, signature) then return true; end
	end
	return false;
end

-- Topics ---------------------------------------------------------------------------
--
-- What is stored for a topic: { last (time of the last activity), threads = { main = thread, [side] = thread } }
-- A thread:
--   members   { { jid, since }, ... } in the order of succession
--   owner, ended, part, number, received   as in the last record
--   last      ID of the last record
--   entries   { [ID] = { prev, part, n, order, author, data (hash of the letter), missing (the letter is), since = { [part] = true } } }
--   wanted    { [ID] = order } of entries that members can supply
--   positions { [jid] = { delivered, read, undelivered, unreadable = { [ID] = true } } }
--   out       { [jid] = { { id, time, bare }, ..., tries } } what has not been delivered yet

local topics = setmetatable({}, { __mode = "v" }); -- all that are in use, so that there is only one object for each
local recent = cache.new(module:get_option_number("mail_service_cache_size", 500));

local function get_topic(node)
	local topic = topics[node];
	if not topic then
		local data, err = states:get(node);
		if err then error("Could not read topic "..node..": "..tostring(err)); end
		if not data then return nil; end
		topic = { node = node, jid = node.."@"..host, data = data, sending = {} };
		topics[node] = topic;
	end
	recent:set(node, topic);
	return not topic.deleted and topic or nil;
end

local function new_topic(node)
	local topic = { node = node, jid = node.."@"..host, data = { last = now(), threads = {} }, sending = {} };
	return topic;
end

local function save(topic)
	if topic.deleted then return; end
	local ok, err = states:set(topic.node, topic.data);
	if not ok then
		topics[topic.node] = nil; -- what is in memory is not true
		recent:set(topic.node, nil);
		topic.deleted = true;
		error("Could not store topic "..topic.node..": "..tostring(err));
	end
	topic.dirty = nil;
end

-- For what does no harm if it is lost: the accounts recognise repeated deliveries
local function save_soon(topic)
	if topic.dirty then return; end
	topic.dirty = true;
	module:add_timer(1, function ()
		if topic.dirty then save(topic); end
	end);
end

-- Runs f, which changes the topic. If that fails half-way, the change is forgotten, and what
-- is stored counts.
local function change_topic(topic, f)
	local ok, err = pcall(f);
	if ok then return; end
	topic.deleted = true;
	topics[topic.node] = nil;
	recent:set(topic.node, nil);
	error(err);
end

local function member_of(thread, jid)
	for i, member in ipairs(thread.members) do
		if member.jid == jid then return member, i; end
	end
end

-- The thread, if this account may know of it
local function thread_for(topic, side, jid)
	local thread = topic and topic.data.threads[side or "main"];
	local member = thread and member_of(thread, jid);
	if not member then error(unknown()); end
	return thread, member;
end

-- Whether a member may know of an entry. Every record since the beginning of a part lists
-- somebody whose access begins there, as long as there is anybody.
local function visible(entry, member)
	return entry ~= nil and (not member.since or entry.since ~= nil and entry.since[member.since] == true);
end

local function since_set(members)
	local set;
	for _, member in ipairs(members) do
		if member.since then
			set = set or {};
			set[member.since] = true;
		end
	end
	return set;
end

local function item_key(topic, id) return topic.node.."/"..to_hex(id); end

local function get_item(topic, id)
	local item, err = entry_store:get(item_key(topic, id));
	if err then error("Could not read an entry of "..topic.jid..": "..tostring(err)); end
	return item;
end

local function set_item(topic, id, item)
	local ok, err = entry_store:set(item_key(topic, id), item);
	if not ok then error("Could not store an entry of "..topic.jid..": "..tostring(err)); end
end

local function record_element(name, topic, id)
	return elem(name):add_child(mail.entry_element(get_item(topic, id), nil, nil, true));
end

local function members_changed(topic, thread)
	return mkerr("modify", "conflict", record_element("members-changed", topic, thread.last));
end

-- Receipts ---------------------------------------------------------------------------

local function position_element(thread, jid, viewer)
	local position = thread.positions[jid];
	if not position then return nil; end
	local el = st.stanza("position", { jid = jid });
	for _, name in ipairs { "delivered", "read" } do
		if visible(thread.entries[position[name]], viewer) then el.attr[name] = position[name]; end
	end
	if visible(thread.entries[position.undelivered], viewer) then el.attr.undelivered = "true"; end
	for id in pairs(position.unreadable or {}) do
		if visible(thread.entries[id], viewer) then el:tag("unreadable", { entry = id }):up(); end
	end
	if not (el.attr.delivered or el.attr.read or el.attr.undelivered or el.tags[1]) then return nil; end
	return el;
end

local function tell_position(topic, side, jid)
	local thread = topic.data.threads[side];
	for _, member in ipairs(thread.members) do
		local position = member.jid ~= jid and position_element(thread, jid, member);
		if position then
			module:send(st.message({ type = "headline", from = topic.jid, to = member.jid })
				:add_child(elem("positions", { side = side ~= "main" and side or nil }):add_child(position)));
		end
	end
end

-- Delivery ------------------------------------------------------------------------------

local member_gone; -- defined below

local function deliver_next(topic, side, jid)
	local thread = topic.data.threads[side];
	local queue = thread and thread.out[jid];
	local token = side.." "..jid;
	if topic.deleted or not queue or topic.sending[token] then return; end
	local next_one = queue[1];
	if not next_one then
		thread.out[jid] = nil;
		return save_soon(topic);
	end
	local item = get_item(topic, next_one.id);

	local function done()
		if queue[1] == next_one then table.remove(queue, 1); end
		queue.tries = nil;
		save_soon(topic);
		return deliver_next(topic, side, jid);
	end
	local function give_up()
		module:log("info", "Could not deliver an entry of %s to %s", topic.jid, jid);
		if member_of(thread, jid) then
			thread.positions[jid] = thread.positions[jid] or {};
			thread.positions[jid].undelivered = next_one.id;
			tell_position(topic, side, jid);
		end
		return done();
	end
	if not item then return done(); end

	topic.sending[token] = true;
	local el = elem("deliver"):add_child(mail.entry_element(item, item_key(topic, next_one.id), item.keys and item.keys[jid], next_one.bare));
	mail.send_iq("set", topic.jid, jid, el, deliver_timeout):next(function ()
		topic.sending[token] = nil;
		return done();
	end, function (e)
		topic.sending[token] = nil;
		if topic.deleted or thread.out[jid] ~= queue then return; end
		local condition = type(e) == "table" and e.condition;
		if condition == "forbidden" or condition == "item-not-found" then
			if not member_of(topic.data.threads.main, jid) then return done(); end
			module:log("debug", "%s doesn't accept %s any more (%s)", jid, topic.jid, condition);
			return member_gone(topic, jid);
		elseif type(e) == "table" and e.type == "modify" then
			-- The same request can't succeed later, and what follows shouldn't wait for it
			return give_up();
		elseif now() - next_one.time > delivery_days * 86400 then
			return give_up();
		end
		queue.tries = (queue.tries or 0) + 1;
		save_soon(topic);
		module:add_timer(mail.backoff(queue.tries), function () deliver_next(topic, side, jid); end);
	end):catch(function (e)
		module:log("error", "Delivery from %s to %s: %s", topic.jid, jid, e);
	end);
end

local function enqueue(thread, jid, id, bare)
	local queue = thread.out[jid] or {};
	thread.out[jid] = queue;
	queue[#queue+1] = { id = id, time = now(), bare = bare };
end

local function deliver_all(topic)
	for side, thread in pairs(topic.data.threads) do
		local jids = {};
		for jid in pairs(thread.out) do jids[#jids+1] = jid; end
		for _, jid in ipairs(jids) do deliver_next(topic, side, jid); end
	end
end

-- The chain of records ----------------------------------------------------------------------

local function new_thread(members, owner)
	return { members = members, owner = owner, number = 0, received = 0, entries = {}, wanted = {}, positions = {}, out = {}, order = 0 };
end

local function random_part()
	return (require "util.random".bytes(8):gsub(".", function (c) return ("%02x"):format(c:byte()); end));
end

-- Creates, signs and stores the next record of a thread, and queues it for all members. The topic
-- has to be saved afterwards. 'what' has:
--   author, changes = { { name, attr } }, new_part, recipients_too = { jid } (get only the record),
--   and for a letter: held (from mail.collect), key_hash, keys = { [jid] = key packets as in mail.with_key }
local function append(topic, side, what)
	local thread = topic.data.threads[side];
	local received = math.max(now(), thread.received);
	local part = (what.new_part or not thread.part) and (what.part or random_part()) or thread.part;
	local number = part == thread.part and thread.number + 1 or 1;
	local record = elem("record", {
		version = "1", topic = topic.jid, side = side ~= "main" and side or nil;
		part = part, number = int(number), received = datetime.datetime(received);
		author = what.author, previous = thread.last, ended = thread.ended and "true" or nil;
	});
	for _, change in ipairs(what.changes) do record:tag(change.name, change.attr):up(); end
	local held = what.held;
	if held then
		record:tag("data", { size = int(held.data.size), sha256 = held.data.sha256, ["key-hash"] = what.key_hash }):up();
		for _, file in ipairs(held.files) do
			record:tag("file", { size = int(file.size), sha256 = file.sha256 }):up();
		end
	end
	for _, member in ipairs(thread.members) do
		record:tag("member", { jid = member.jid, owner = member.jid == thread.owner and "true" or nil, since = member.since }):up();
	end

	local raw = tostring(record);
	local id = sha256(raw);
	local signature = assert(native.sign(keys[1].secret, raw));
	set_item(topic, id, {
		record = base64.encode(raw), signature = base64.encode(signature);
		data = held and held.data, files = held and held.files, keys = what.keys;
	});
	if held then mail.keep(held, item_key(topic, id)); end

	thread.order = thread.order + 1;
	thread.entries[id] = {
		prev = thread.last, part = part, n = number, order = thread.order, author = what.author;
		data = held and held.data.sha256, since = since_set(thread.members);
	};
	thread.last, thread.part, thread.number, thread.received = id, part, number, received;
	for _, member in ipairs(thread.members) do enqueue(thread, member.jid, id); end
	for _, jid in ipairs(what.recipients_too or {}) do enqueue(thread, jid, id, true); end
	topic.data.last = now();
	return id;
end

local function without(members, jid)
	local rest = {};
	for _, member in ipairs(members) do
		if member.jid ~= jid then rest[#rest+1] = member; end
	end
	return rest;
end

local function delete_topic(topic)
	-- The line that shows later which record was the last one comes first
	local kept = lines:get(topic.node) or { sides = {} };
	for side, thread in pairs(topic.data.threads) do
		if side == "main" then kept.main = thread.last; else kept.sides[side] = thread.last; end
	end
	local ok, err = lines:set(topic.node, kept);
	if not ok then error("Could not store the last records of "..topic.jid..": "..tostring(err)); end
	ok, err = states:set(topic.node, nil);
	if not ok then error("Could not delete "..topic.jid..": "..tostring(err)); end
	topic.deleted = true;
	topics[topic.node] = nil;
	recent:set(topic.node, nil);
	for _, thread in pairs(topic.data.threads) do
		for id in pairs(thread.entries) do
			local item = get_item(topic, id);
			if item then
				mail.release_all(item, item_key(topic, id));
				entry_store:set(item_key(topic, id), nil);
			end
		end
	end
	module:log("info", "Deleted topic %s", topic.jid);
end

-- Takes an account out of the side threads, after it has left the topic or was removed
local function leave_sides(topic, jid, author)
	for side, thread in pairs(topic.data.threads) do
		if side ~= "main" and member_of(thread, jid) then
			thread.members = without(thread.members, jid);
			thread.positions[jid], thread.out[jid] = nil, nil;
			append(topic, side, { author = author, changes = { { name = "left", attr = { jid = jid } } } });
		end
	end
end

-- An account leaves by itself ('author' is given), or is not reachable any more
function member_gone(topic, jid, author)
	local thread = topic.data.threads.main;
	if not member_of(thread, jid) then return; end
	local id;
	change_topic(topic, function ()
		thread.members = without(thread.members, jid);
		if thread.owner == jid then thread.owner = thread.members[1] and thread.members[1].jid; end
		thread.positions[jid], thread.out[jid] = nil, nil;
		leave_sides(topic, jid, author);
		id = append(topic, "main", { author = author, changes = { { name = "left", attr = { jid = jid } } }, recipients_too = author and { jid } });
		if #thread.members > 0 then save(topic); end
	end);
	if #thread.members == 0 then
		if author then -- only for the user's other devices
			mail.send_iq("set", topic.jid, jid, record_element("deliver", topic, id)):catch(function () end);
		end
		return delete_topic(topic);
	end
	deliver_all(topic);
end

-- Requests ------------------------------------------------------------------------------------

local throttles = cache.new(10000);
local function limit(what, jid, rate, period)
	local t = throttles:get(what.." "..jid);
	if not t then
		t = throttle.create(rate, period);
		throttles:set(what.." "..jid, t);
	end
	if not t:poll(1) then error(mkerr("wait", "resource-constraint", nil, "Too many requests, try again later")); end
end

local function may_start(jid)
	if restrict_creation == "local" then
		local _, domain = jid_split(jid);
		return domain == host:match("^[^.]+%.(.+)$");
	elseif restrict_creation then
		if module.may then return module:may(":start-topic", jid); end
		return require "core.usermanager".is_admin(jid, host); -- Prosody 0.12
	end
	return true;
end
if module.default_permission then module:default_permission("prosody:admin", ":start-topic"); end

local function same_list(to, members)
	if #to ~= #members then return false; end
	for i, member in ipairs(members) do
		if to[i].jid ~= member.jid then return false; end
	end
	return true;
end

local change_names = { start = true, add = true, remove = true, owner = true, ["end"] = true, reopen = true, objection = true };

local function parse_post(el, from)
	local request = { from = from, side = el.attr.side, to = {}, keys = {}, files = {}, changes = {} };
	if request.side and not mail.is_side(request.side) then error(bad("Invalid 'side'")); end
	for _, c in ipairs(each(el)) do
		if change_names[c.name] then
			local first = request.changes[1];
			if first and not (first.name == "add" and c.name == "add") then error(bad("More than one kind of change")); end
			local attr = {};
			local allowed = c.name == "start" and { "continues", "entry" } or c.name == "add" and { "jid", "history" }
				or c.name == "objection" and { "entry", "service", "fingerprint" } or (c.name == "remove" or c.name == "owner") and { "jid" } or {};
			for _, name in ipairs(allowed) do attr[name] = c.attr[name]; end
			if (c.name == "add" or c.name == "remove" or c.name == "owner") and not (attr.jid and mail.is_account(attr.jid)) then
				error(bad("Invalid 'jid' in <"..c.name.."/>"));
			end
			request.changes[#request.changes+1] = { name = c.name, attr = attr };
		elseif c.name == "to" then
			local jid = c.attr.jid;
			if not jid or not mail.is_account(jid) then error(bad("Invalid 'jid' in <to/>")); end
			if request.keys[jid] ~= nil then error(bad("Recipient is listed twice")); end
			request.to[#request.to+1] = { jid = jid };
			request.keys[jid] = mail.key_packet(c) or false;
		elseif c.name == "data" and not request.data then
			request.data = mail.parse_data(c);
			request.key_hash = c.attr["key-hash"];
		elseif c.name == "file" then
			request.files[#request.files+1] = mail.parse_data(c);
		elseif c.name == "entry" and not request.old then
			request.old = mail.parse_entry(c);
		else
			error(bad("Unexpected <"..c.name.."/>"));
		end
	end
	if not request.data or not mail.is_hash(request.key_hash) then error(bad("The letter or its key hash is missing")); end
	if #request.to == 0 then error(bad("No recipients")); end
	if #request.files > max_files then error(mkerr("modify", "policy-violation", nil, "Too many files")); end
	return request;
end

local function find_letter(thread, author, hash)
	for id, entry in pairs(thread.entries) do
		if entry.data == hash and entry.author == author then return id; end
	end
end

-- Checks a <start/>, and returns the thread as it will be
local function plan_start(request, node, topic)
	local start, from = request.changes[1].attr, request.from;
	local members, owner = {}, nil;
	if request.side then
		local main, own = thread_for(topic, nil, from);
		if start.continues or start.entry or request.old then error(bad("Side threads can't be continued")); end
		local existing = topic.data.threads[request.side];
		if existing then
			local id = member_of(existing, from) and find_letter(existing, from, request.data.sha256);
			if id then return nil, id; end
			error(mkerr("cancel", "conflict", elem("address-taken")));
		elseif (lines:get(node) or { sides = {} }).sides[request.side] then
			error(mkerr("cancel", "conflict", elem("address-taken")));
		end
		if #request.to < 2 or request.to[1].jid ~= own.jid then error(bad("The author comes first, followed by at least one other member")); end
		for _, to in ipairs(request.to) do
			if not member_of(main, to.jid) then error(members_changed(topic, main)); end
			members[#members+1] = { jid = to.jid };
		end
		return new_thread(members);
	end

	if topic then
		local main = topic.data.threads.main;
		local id = member_of(main, from) and find_letter(main, from, request.data.sha256);
		if id then return nil, id; end
	end
	if topic or lines:get(node) then error(mkerr("cancel", "conflict", elem("address-taken"))); end
	if not node:match("^[a-z0-9]+$") or #node ~= 20 then error(mkerr("modify", "jid-malformed", nil, "The address has to consist of 20 characters from a to z and 0 to 9")); end
	if not may_start(from) then error(mkerr("auth", "forbidden")); end
	if #request.to > max_members then error(mkerr("modify", "policy-violation", nil, "Too many members")); end

	if start.continues or start.entry or request.old then
		-- Members, order and owner come from the last record of the old topic
		local old = request.old;
		if not (old and start.continues and old.id == start.entry and old.record.topic == start.continues and not old.record.side) then
			error(bad("To continue a topic, its last record has to be included"));
		end
		if not mail.has_member(old.record, from) then error(mkerr("auth", "forbidden")); end
		if not old.record.owner or not same_list(request.to, old.record.members) then error(bad("The recipients have to be the members in the old record")); end
		members, owner = old.record.members, old.record.owner;
	else
		if request.to[1].jid ~= from then error(bad("The author comes first")); end
		for i, to in ipairs(request.to) do members[i] = { jid = to.jid }; end
		owner = from;
	end
	local thread = new_thread(members, owner);
	if request.old then thread.last = request.old.id; end
	return thread;
end

-- Checks a request to post. Returns what append() needs and a function that changes the
-- thread, or the ID of the entry if the same letter was accepted before.
local function plan(request, node)
	local topic, from = get_topic(node), request.from;
	local change = request.changes[1];
	if change and change.name == "start" then
		local thread, id = plan_start(request, node, topic);
		if id then return nil, id, topic; end
		return function ()
			topic = topic or new_topic(node);
			topic.data.threads[request.side or "main"] = thread;
			return topic, {};
		end;
	elseif request.old then
		error(bad("Unexpected <entry/>"));
	end

	local side = request.side or "main";
	local thread, author = thread_for(topic, request.side, from);
	local id = find_letter(thread, from, request.data.sha256);
	if id then return nil, id, topic; end

	local members, owner, ended, new_part, removed = thread.members, thread.owner, thread.ended, nil, nil;
	if not change then
		if side ~= "main" and #members < 2 then error(mkerr("cancel", "not-allowed", nil, "Nobody else is left")); end
	elseif side ~= "main" then
		error(bad("Not possible in a side thread"));
	elseif change.name == "add" then
		members = {};
		for i, member in ipairs(thread.members) do members[i] = member; end
		for _, add in ipairs(request.changes) do
			local jid, history = add.attr.jid, add.attr.history;
			if history ~= "all" and history ~= "none" then error(bad("Invalid 'history'")); end
			if member_of({ members = members }, jid) then error(members_changed(topic, thread)); end
			if history == "none" then new_part = new_part or random_part(); end
			members[#members+1] = { jid = jid, since = history == "none" and new_part or history == "all" and author.since or nil };
		end
		if #members > max_members then error(mkerr("modify", "policy-violation", nil, "Too many members")); end
	elseif change.name == "remove" or change.name == "owner" then
		local jid = change.attr.jid;
		if from ~= owner then error(mkerr("auth", "forbidden", nil, "Only the owner can do this")); end
		if jid == from then error(bad("The owner can't do this to themselves")); end
		if not member_of(thread, jid) then error(members_changed(topic, thread)); end
		if change.name == "remove" then
			members, removed = without(members, jid), jid;
		else
			owner = jid;
		end
	elseif change.name == "end" then
		ended = true;
	elseif change.name == "reopen" then
		ended = false;
	elseif change.name == "objection" then
		local attr = change.attr;
		if not (attr.entry and mail.is_hash(attr.entry) or attr.service and (attr.fingerprint or ""):match("^%x+$")) then error(bad("Invalid objection")); end
	end
	if not same_list(request.to, members) then error(members_changed(topic, thread)); end

	return function ()
		thread.members, thread.owner, thread.ended = members, owner, ended;
		if removed then thread.positions[removed] = nil; end
		return topic, { new_part = new_part ~= nil, part = new_part, removed = removed };
	end;
end

-- An entry that was not created here. 'order' puts it in its place for receipts.
local function add_foreign(topic, side, entry, held, order)
	local thread = topic.data.threads[side];
	local record = entry.record;
	local missing = record.data ~= nil and not (held and held.data) or #record.files > (held and #held.files or 0);
	set_item(topic, entry.id, {
		record = base64.encode(entry.raw), signature = entry.signature, foreign = true;
		data = held and held.data, files = held and held.files, keys = {};
	});
	if held then mail.keep(held, item_key(topic, entry.id)); end
	thread.entries[entry.id] = {
		prev = record.previous, part = record.part, n = record.number, order = order, author = record.author;
		data = record.data and record.data.sha256, missing = missing or nil, since = since_set(record.members);
	};
	thread.wanted[entry.id] = nil;
	if record.previous and not thread.entries[record.previous] then thread.wanted[record.previous] = order - 1; end
end

local function posted(topic, id) return record_element("posted", topic, id); end

local handlers = {};

handlers["set:post"] = function (el, from, node)
	local request = parse_post(el, from);
	limit("post", from, letters_per_minute, 60);
	local _, existing, topic = plan(request, node);
	if existing then return posted(topic, existing); end
	if request.changes[1] and request.changes[1].name == "start" and not request.side then limit("start", from, topics_per_hour, 3600); end

	return mail.collect(request.data, request.files, max_letter, max_file):next(function (held)
		-- Something may have changed while files were fetched
		local ok, apply, id;
		ok, apply, id, topic = pcall(plan, request, node);
		if not ok or id then
			mail.drop(held);
			if not ok then error(apply); end
			return posted(topic, id);
		end
		local what;
		topic, what = apply();
		change_topic(topic, function ()
			local side = request.side or "main";
			local thread = topic.data.threads[side];
			what.author, what.changes, what.held, what.key_hash = from, request.changes, held, request.key_hash;
			what.keys = {};
			for jid, key in pairs(request.keys) do what.keys[jid] = mail.with_key(nil, nil, key); end
			what.recipients_too = what.removed and { what.removed } or nil;
			if request.old then add_foreign(topic, side, request.old, nil, 0); end
			id = append(topic, side, what);
			if what.removed then leave_sides(topic, what.removed, from); end
			local change = request.changes[1];
			if change and change.name == "objection" and change.attr.entry and not thread.entries[change.attr.entry] then
				thread.wanted[change.attr.entry] = 0;
			end
			save(topic);
		end);
		topics[node] = topic;
		recent:set(node, topic);
		deliver_all(topic);
		return posted(topic, id);
	end);
end

handlers["set:leave"] = function (_, from, node)
	local topic = get_topic(node);
	thread_for(topic, nil, from);
	member_gone(topic, from, from);
	return true;
end

handlers["get:history"] = function (el, from, node)
	local topic = get_topic(node);
	local thread, member = thread_for(topic, el.attr.side, from);
	local before, inclusive = el.attr.before, el.attr.from;
	local id = thread.last;
	if before or inclusive then
		local entry = thread.entries[before or inclusive];
		if before and inclusive then error(bad("Either 'before' or 'from'")); end
		if not visible(entry, member) then error(unknown()); end
		id = inclusive or entry.prev;
	end
	local max = math.min(tonumber(el.attr.max) or 20, max_page);
	local reply, count, bytes = elem("history", { side = el.attr.side }), 0, 0;
	while id and count < max do
		local entry = thread.entries[id];
		if not visible(entry, member) then break; end
		local item = get_item(topic, id);
		if not item then break; end
		bytes = bytes + mail.weight(item);
		if count > 0 and bytes > max_page_bytes then break; end
		reply:add_child(mail.entry_element(item, item_key(topic, id), item.keys and item.keys[from]));
		count, id = count + 1, entry.prev;
	end
	return reply;
end

handlers["set:position"] = function (el, from, node)
	local topic = get_topic(node);
	local thread, member = thread_for(topic, el.attr.side, from);
	local position = thread.positions[from] or {};
	local changed = false;
	for _, name in ipairs { "delivered", "read" } do
		local id = el.attr[name];
		if id then
			local entry, known = thread.entries[id], thread.entries[position[name]];
			if not visible(entry, member) then error(unknown()); end
			if not known or entry.order > known.order then
				position[name], changed = id, true;
			end
		end
	end
	for _, unreadable in ipairs(each(el, "unreadable")) do
		local id = unreadable.attr.entry;
		if not visible(thread.entries[id], member) then error(unknown()); end
		position.unreadable = position.unreadable or {};
		if not position.unreadable[id] then position.unreadable[id], changed = true, true; end
	end
	local delivered, undelivered = thread.entries[position.delivered], thread.entries[position.undelivered];
	if delivered and undelivered and delivered.order >= undelivered.order then position.undelivered, changed = nil, true; end
	if changed then
		thread.positions[from] = position;
		save_soon(topic);
		tell_position(topic, el.attr.side or "main", from);
	end
	return true;
end

handlers["get:positions"] = function (el, from, node)
	local thread, viewer = thread_for(get_topic(node), el.attr.side, from);
	local reply = elem("positions", { side = el.attr.side });
	for _, member in ipairs(thread.members) do
		local position = position_element(thread, member.jid, viewer);
		if position then reply:add_child(position); end
	end
	return reply;
end

-- Whether there can be entries for this member that the server doesn't have
local function is_incomplete(thread, member)
	if not member.since then return next(thread.wanted) ~= nil; end
	for _, entry in pairs(thread.entries) do
		if entry.part == member.since and entry.n == 1 then return false; end
	end
	return true;
end

handlers["set:reseal"] = function (el, from, node)
	local topic = get_topic(node);
	local side = el.attr.side or "main";
	local thread, giver = thread_for(topic, el.attr.side, from);
	local receiver = member_of(thread, el.attr.jid);
	if not receiver then
		if side == "main" then error(members_changed(topic, thread)); end
		error(unknown());
	end
	local list = each(el, "key");
	if #list == 0 or #list > 100 then error(bad("Between 1 and 100 keys")); end
	local packets, missing = {}, elem("history-missing");
	for i, key in ipairs(list) do
		local id, packet = key.attr.entry, mail.key_packet(key);
		if not mail.is_hash(id) or not packet then error(bad("Invalid <key/>")); end
		local entry = thread.entries[id];
		if entry and not (visible(entry, giver) and visible(entry, receiver)) or not entry and not is_incomplete(thread, receiver) then
			error(unknown());
		elseif not entry or entry.missing then
			missing:tag("missing", { entry = id }):up();
		elseif not entry.data then
			error(bad("There is no letter in this entry"));
		end
		packets[i] = { id = id, packet = packet };
	end
	if missing.tags[1] then error(mkerr("modify", "conflict", missing)); end
	local position = thread.positions[receiver.jid];
	for _, key in ipairs(packets) do
		local item = get_item(topic, key.id);
		item.keys = item.keys or {};
		item.keys[receiver.jid] = mail.with_key(item.keys[receiver.jid], from, key.packet);
		set_item(topic, key.id, item);
		if position and position.unreadable then
			position.unreadable[key.id] = nil;
			if not next(position.unreadable) then position.unreadable = nil; end
		end
		enqueue(thread, receiver.jid, key.id);
	end
	topic.data.last = now();
	save(topic);
	deliver_all(topic);
	return true;
end

handlers["set:supply"] = function (el, from, node)
	thread_for(get_topic(node), nil, from);
	local work = promise.resolve();
	for _, entry_el in ipairs(each(el, "entry")) do
		local entry = mail.parse_entry(entry_el);
		local side = entry.record.side or "main";
		-- What is still needed of this entry: "all", "letter", or nil
		local function needed()
			local topic = get_topic(node);
			local thread = thread_for(topic, entry.record.side, from);
			local known = thread.entries[entry.id];
			if known then return known.missing and mail.is_complete(entry) and "letter" or nil, topic, thread, known; end
			if not thread.wanted[entry.id] then
				error(mkerr("cancel", "not-acceptable", nil, "No entry that the server has comes after this one"));
			end
			return "all", topic, thread;
		end
		work = work:next(function ()
			if not needed() then return; end
			return mail.collect(entry.data, entry.files, max_letter, max_file):next(function (held)
				local ok, what, topic, thread, known = pcall(needed);
				if not ok or not what then
					mail.drop(held);
					if not ok then error(what); end
					return;
				end
				if what == "letter" then
					local item = get_item(topic, entry.id);
					item.data, item.files = held.data, held.files;
					set_item(topic, entry.id, item);
					mail.keep(held, item_key(topic, entry.id));
					known.missing = nil;
				else
					add_foreign(topic, side, entry, held, thread.wanted[entry.id]);
				end
				topic.data.last = now();
				save(topic);
			end);
		end);
	end
	return work:next(function () return true; end);
end

handlers["set:restore"] = function (el, from, node)
	local entry_el = child(el, "entry");
	if not entry_el then error(bad("No entry")); end
	local entry = mail.parse_entry(entry_el);
	local record = entry.record;
	local side = record.side or "main";
	if record.topic ~= node.."@"..host then error(bad("The record belongs to another topic")); end
	if not entry.signature or not is_own_signature(entry.raw, base64.decode(entry.signature)) then
		error(mkerr("cancel", "not-acceptable", elem("unverifiable")));
	end
	if not mail.has_member(record, from) then error(unknown()); end

	local topic = get_topic(node);
	if side ~= "main" then thread_for(topic, nil, from); end
	local kept = lines:get(node) or { sides = {} };
	if topic and topic.data.threads[side] then
		-- Somebody else was faster
		thread_for(topic, record.side, from);
		return true;
	end
	local last = kept.sides[side];
	if side == "main" then last = kept.main; end
	if not last then error(mkerr("cancel", "not-acceptable", elem("unverifiable"))); end
	if last ~= entry.id then error(mkerr("cancel", "conflict", elem("outdated"))); end

	topic = topic or new_topic(node);
	local thread = new_thread(record.members, record.owner);
	thread.last, thread.part, thread.number, thread.received, thread.ended = entry.id, record.part, record.number, record.received, record.ended;
	topic.data.threads[side] = thread;
	topic.data.last = now();
	add_foreign(topic, side, entry, nil, 0);
	if side ~= "main" then
		-- Who has left the topic in the meantime
		local main, gone = topic.data.threads.main, {};
		for _, member in ipairs(record.members) do
			if not member_of(main, member.jid) then gone[#gone+1] = member.jid; end
		end
		for _, jid in ipairs(gone) do
			thread.members = without(thread.members, jid);
			append(topic, side, { changes = { { name = "left", attr = { jid = jid } } } });
		end
	end
	topics[node] = topic;
	recent:set(node, topic);
	save(topic);
	if side == "main" then kept.main = nil; else kept.sides[side] = nil; end
	lines:set(node, next(kept.sides) and kept or nil);
	deliver_all(topic);
	module:log("info", "%s brought back %s", from, topic.jid);
	return true;
end

module:hook("iq/bare", function (event)
	local stanza = event.stanza;
	local el = stanza.tags[1];
	if (stanza.attr.type ~= "get" and stanza.attr.type ~= "set") or not el or el.attr.xmlns ~= xmlns_mail then return; end
	local handler = handlers[stanza.attr.type..":"..el.name];
	if not handler then return; end
	return mail.handler(function ()
		return handler(el, jid_bare(stanza.attr.from), (jid_split(stanza.attr.to)));
	end)(event);
end);

module:hook("iq-get/host/"..xmlns_mail..":limits", mail.handler(function ()
	return elem("limits", {
		retention = int(math.floor(retention_days)), delivery = int(math.floor(delivery_days));
		["max-letter"] = int(max_letter), ["max-file"] = int(max_file), ["max-members"] = int(max_members);
	});
end));

module:hook("iq-get/host/"..xmlns_mail..":certificate", mail.handler(function (el)
	for _, key in ipairs(keys) do
		if not el.attr.fingerprint or el.attr.fingerprint == key.fingerprint then
			return elem("certificate"):text(base64.encode(key.certificate));
		end
	end
	error(unknown());
end));

-- Regular work --------------------------------------------------------------------------------

local function all_nodes()
	local nodes = {};
	for node in states:users() do nodes[#nodes+1] = node; end
	return nodes;
end

module:daily("Delete old mail topics", function ()
	for _, node in ipairs(all_nodes()) do
		local topic = get_topic(node);
		if topic and now() - topic.data.last > retention_days * 86400 then
			local waiting = false;
			for _, thread in pairs(topic.data.threads) do waiting = waiting or next(thread.out) ~= nil; end
			if not waiting then delete_topic(topic); end
		end
	end
end);

-- What was not delivered before a restart
module:add_timer(module:get_option_number("mail_service_startup_delay", 10), function ()
	for _, node in ipairs(all_nodes()) do
		local topic = get_topic(node);
		if topic then deliver_all(topic); end
	end
end);

for directory in module:get_option_set("mail_service_directories", {}) do
	local function register(tries)
		mail.send_iq("set", host, directory, elem("register-service")):next(function ()
			module:log("info", "Registered with the key directory %s", directory);
		end, function (e)
			module:log(tries == 1 and "warn" or "debug", "Could not register with the key directory %s: %s", directory, type(e) == "table" and e.condition or e);
			if tries < 100 then module:add_timer(mail.backoff(tries), function () register(tries + 1); end); end
		end);
	end
	module:add_timer(5, function () register(1); end);
end

local function save_all()
	for _, topic in pairs(topics) do
		if topic.dirty then save(topic); end
	end
end
module:hook_global("server-stopping", save_all);

local unload_common = module.unload;
function module.unload()
	save_all();
	unload_common();
end
