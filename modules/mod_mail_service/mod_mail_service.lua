-- Mail Topics (urn:xmpp:mail-topics:1), mail service
--
--   Component "mail.example.org" "mail_service"
--
-- Hosts the topics: puts the letters in order, signs a record of each one, delivers them to the accounts, and
-- decides which devices are in the MLS groups (mail_groups.lib.lua). It has no key that opens a letter.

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
local each, int, sha256, to_hex, elem = mail.each, mail.int, mail.sha256, mail.to_hex, mail.el;
local groups = module:require "mod_mail_service/mail_groups";
local native = groups.native;

module:depends("disco");
module:add_identity("collaboration", "mail-topics", module:get_option_string("name", "Mail"));
module:add_feature(xmlns_mail);
mail.serve_blobs("/mail-topics");

local restrict_creation = module:get_option("mail_service_restrict_creation", "local"); -- "local" (this server, and domains above this one), true (admins) or false
local retention_days = module:get_option_number("mail_service_retention_days", 180);
local delivery_days = module:get_option_number("mail_service_delivery_days", 30);
local max_letter = module:get_option_number("mail_service_max_letter", 1024 * 1024);
local max_file = module:get_option_number("mail_service_max_file", 25 * 1024 * 1024);
local max_files = module:get_option_number("mail_service_max_files", 50);
local max_members = module:get_option_number("mail_service_max_members", 200);
local letters_per_minute = module:get_option_number("mail_service_letters_per_minute", 60);
local topics_per_hour = module:get_option_number("mail_service_topics_per_hour", 200);
local deliver_timeout = module:get_option_number("mail_service_deliver_timeout", 180);
local signing_key_days = module:get_option_number("mail_service_signing_key_days", 0); -- after which there is a new key, 0 for never
local max_page, max_page_bytes = 100, 200000;

if retention_days < 90 then module:log("warn", "mail_service_retention_days is below the 90 days that Mail Topics recommends"); end
if delivery_days < 14 then module:log("warn", "mail_service_delivery_days is below the 14 days that Mail Topics requires"); end

local states = module:open_store("mail1_topics"); -- by localpart
local entry_store = module:open_store("mail1_entries"); -- by "localpart/ID of the entry in hexadecimal"
local taken = module:open_store("mail1_taken"); -- by localpart: { sides = { [side] = true } }, of topics that were deleted
local key_store = module:open_store("mail1_signing_keys");

-- The signing key of the service (section 8.2) ------------------------------------

local keys; -- { { id, public, private, from, until_ }, ... }, the current one first. The others have no private part.

local function new_signing_key()
	local private, public = native.generate_key();
	-- The thumbprint of RFC 7638
	local id = mail.to_url(native.sha256(('{"crv":"Ed25519","kty":"OKP","x":"%s"}'):format(mail.to_url(public))));
	local list = { { id = id, public = base64.encode(public), private = base64.encode(private), from = now() } };
	for i, key in ipairs(keys or {}) do list[i+1] = { id = key.id, public = key.public, from = key.from, until_ = key.until_ or now() }; end
	local ok, err = key_store:set(host, { keys = list });
	if not ok then error("Could not store the signing key: "..tostring(err)); end
	keys = list;
	module:log("info", "Created the signing key %s", id);
end

do
	local stored, err = key_store:get(host);
	if err then error("Could not read the signing keys: "..tostring(err)); end
	keys = stored and stored.keys;
	if not keys then new_signing_key(); end
end

-- A record as JSON Web Signature in the compact form
local function sign_record(raw)
	local header = ('{"alg":"Ed25519","typ":"xmpp-mail-record","kid":"%s"}'):format(keys[1].id);
	local input = mail.to_url(header).."."..mail.to_url(raw);
	return input.."."..mail.to_url(assert(native.sign(base64.decode(keys[1].private), input)));
end

-- Topics ---------------------------------------------------------------------------
--
-- What is stored for a topic: { last (time of the last activity), reached = { [jid] = true } (accounts that got an entry),
--   threads = { main = thread, [side] = thread } }
-- A thread:
--   members   { { jid, since }, ... } in the order of succession
--   owner, ended, part, number, received   as in the last record
--   last      ID of the last record
--   entries   { [ID] = { prev, part, n, order, author, data (hash of the letter), since = { [part] = true } } }
--   owed      { [ID] = { [jid] = true } } letters that we lack, and who was added with a right to them since
--   positions { [jid] = { delivered, undelivered = { ID }, version, gid, epoch, data (the encrypted receipt) } }
--   out       { [jid] = { { id, time, what }, ..., tries } } what has not been delivered yet. 'what' as in mail.entry_element.
--   mls       see mail_groups.lib.lua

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
	local topic = { node = node, jid = node.."@"..host, data = { last = now(), reached = {}, threads = {} }, sending = {} };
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

groups.save = save;

function groups.members_of(thread)
	local list = {};
	for i, member in ipairs(thread.members) do list[i] = member.jid; end
	return list;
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
	return elem(name):add_child(mail.entry_element(get_item(topic, id), nil, "record"));
end

-- Whether a part of an entry is lost, for example because the server was restored from an older backup
local function is_lost(topic, thread, id)
	local item = get_item(topic, id);
	if not item then return true; end
	return thread.entries[id].data ~= nil and not item.data or not mail.has_all(item, item_key(topic, id));
end

local function members_changed(topic, thread)
	return mkerr("modify", "conflict", record_element("members-changed", topic, thread.last));
end

-- Receipts ---------------------------------------------------------------------------

local function epoch_visible(thread, position, member)
	local key = position.gid.." "..int(position.epoch);
	for _, entry in pairs(thread.entries) do
		if entry.key == key and visible(entry, member) then return true; end
	end
	return false;
end

local max_undelivered = 20;

local function position_of(thread, jid)
	local position = thread.positions[jid] or {};
	thread.positions[jid] = position;
	if type(position.undelivered) == "string" then position.undelivered = { position.undelivered }; end -- earlier form
	return position;
end

local function add_undelivered(thread, jid, id)
	local position = position_of(thread, jid);
	local list = position.undelivered or {};
	for _, other in ipairs(list) do
		if other == id then return false; end
	end
	list[#list+1] = id;
	if #list > max_undelivered then table.remove(list, 1); end
	position.undelivered = list;
	return true;
end

-- Only ever forwards
local function set_delivered(thread, jid, id)
	local position = position_of(thread, jid);
	local old = thread.entries[position.delivered];
	if old and old.order >= thread.entries[id].order then return false; end
	position.delivered = id;
	return true;
end

local function position_element(thread, jid, viewer)
	local position = thread.positions[jid];
	if not position then return nil; end
	local el = elem("position", { jid = jid });
	-- A member with 'since' has no key for epochs from before
	if position.data and (not viewer.since or epoch_visible(thread, position, viewer)) then
		el.attr.version, el.attr["group-id"], el.attr.epoch = int(position.version), position.gid, int(position.epoch);
		el:text(position.data);
	end
	if visible(thread.entries[position.delivered], viewer) then el.attr.delivered = position.delivered; end
	local list, undelivered = position.undelivered, {};
	for _, id in ipairs(type(list) == "string" and { list } or list or {}) do
		if visible(thread.entries[id], viewer) then undelivered[#undelivered+1] = id; end
	end
	if undelivered[1] then el.attr.undelivered = table.concat(undelivered, " "); end
	if not (el.attr.version or el.attr.delivered or el.attr.undelivered) then return nil; end
	return el;
end

-- Including the member who has reported, whose other devices need the version
local function tell_position(topic, side, jid)
	local thread = topic.data.threads[side];
	for _, member in ipairs(thread.members) do
		local position = position_element(thread, jid, member);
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
		local entry = thread.entries[next_one.id];
		if member_of(thread, jid) and entry and entry.data and add_undelivered(thread, jid, next_one.id) then
			tell_position(topic, side, jid);
		end
		return done();
	end
	if not item then return done(); end

	topic.sending[token] = true;
	local el = elem("deliver"):add_child(mail.entry_element(item, item_key(topic, next_one.id), next_one.what or jid));
	mail.send_iq("set", topic.jid, jid, el, deliver_timeout):next(function ()
		topic.sending[token] = nil;
		if member_of(topic.data.threads.main, jid) then
			topic.data.reached[jid] = true;
			groups.reached(topic, side, jid);
		end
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

local function enqueue(thread, jid, id, what)
	local queue = thread.out[jid] or {};
	thread.out[jid] = queue;
	queue[#queue+1] = { id = id, time = now(), what = what };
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
	return { members = members, owner = owner, number = 0, received = 0, entries = {}, owed = {}, positions = {}, out = {}, order = 0 };
end

local function random_part()
	return (require "util.random".bytes(8):gsub(".", function (c) return ("%02x"):format(c:byte()); end));
end

-- Creates, signs and stores the next record of a thread, and queues it for all members. The topic
-- has to be saved afterwards. 'what' has:
--   author, changes = { { name, attr } }, new_part, recipients_too = { jid } (get only the record),
--   and for a letter: held (from mail.collect), key, key_hash, mls (from groups.check)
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
	local held, letter = what.held or mail.new_held(), what.held ~= nil;
	if letter then
		groups.contents(topic, side, held, what.mls);
		groups.apply(topic, what.mls);
		record.attr["identity-key"], record.attr["group-id"], record.attr.epoch = what.mls.identity, what.mls.state.gid, int(what.mls.state.epoch);
		record:tag("data", { size = int(held.data.size), sha256 = held.data.sha256, key = what.key, ["key-hash"] = what.key_hash }):up();
		for _, file in ipairs(held.files) do
			record:tag("file", { size = int(file.size), sha256 = file.sha256 }):up();
		end
	end
	for _, member in ipairs(thread.members) do
		record:tag("member", { jid = member.jid, owner = member.jid == thread.owner and "true" or nil, since = member.since }):up();
	end

	local jws = sign_record(tostring(record));
	local id = sha256(jws);
	set_item(topic, id, { record = jws, data = held.data, files = held.files, group = held.group and held.group[1] and held.group or nil });
	mail.keep(held, item_key(topic, id));

	thread.order = thread.order + 1;
	thread.entries[id] = {
		prev = thread.last, part = part, n = number, order = thread.order, author = what.author;
		data = letter and held.data.sha256 or nil, since = since_set(thread.members);
		key = letter and what.mls.state.gid.." "..int(what.mls.state.epoch) or nil;
	};
	thread.last, thread.part, thread.number, thread.received = id, part, number, received;
	for _, member in ipairs(thread.members) do enqueue(thread, member.jid, id); end
	for _, jid in ipairs(what.recipients_too or {}) do enqueue(thread, jid, id, "record"); end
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
	-- The line by which the address stays taken comes first
	local kept = { sides = {} };
	for side in pairs(topic.data.threads) do
		if side ~= "main" then kept.sides[side] = true; end
	end
	local ok, err = taken:set(topic.node, kept);
	if not ok then error("Could not store the address of "..topic.jid..": "..tostring(err)); end
	ok, err = states:set(topic.node, nil);
	if not ok then error("Could not delete "..topic.jid..": "..tostring(err)); end
	topic.deleted = true;
	topics[topic.node] = nil;
	recent:set(topic.node, nil);
	for side, thread in pairs(topic.data.threads) do
		groups.discard(topic, side);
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
		thread.positions[jid], thread.out[jid], topic.data.reached[jid] = nil, nil, nil;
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
	if not restrict_creation then return true; end
	local _, domain = jid_split(jid);
	if restrict_creation == "local" and (prosody.hosts[domain] and prosody.hosts[domain].type == "local"
	or host:sub(-#domain - 1) == "."..domain) then return true; end
	if module.may then return module:may(":start-topic", jid); end
	return require "core.usermanager".is_admin(jid, host); -- Prosody 0.12
end
if module.default_permission then module:default_permission("prosody:admin", ":start-topic"); end

local function same_list(to, members)
	if #to ~= #members then return false; end
	for i, member in ipairs(members) do
		if to[i].jid ~= member.jid then return false; end
	end
	return true;
end

local change_names = { start = true, add = true, remove = true, owner = true, ["end"] = true, reopen = true };

local function unsupported(text) return mkerr("cancel", "feature-not-implemented", nil, text); end

-- Reads a <post/> or a <prepare/>, except for what belongs to MLS
local function parse_request(el, from)
	local request = { from = from, side = el.attr.side, to = {}, files = {}, changes = {} };
	if request.side and not mail.is_side(request.side) then error(bad("Invalid 'side'")); end
	if el.attr["group-id"] then
		request.gid, request.epoch = mail.canonical(el.attr["group-id"]), tonumber(el.attr.epoch);
		if not request.gid or not request.epoch then error(bad("Invalid 'group-id' or 'epoch'")); end
	end
	local listed = {};
	for _, c in ipairs(el.tags) do
		if c.attr.xmlns ~= xmlns_mail then
			if c.attr.xmlns ~= groups.xmlns or el.name ~= "post" or c.name ~= "create" and c.name ~= "commit" then
				error(unsupported("Unknown element <"..c.name.."/>"));
			end
		elseif change_names[c.name] then
			local first = request.changes[1];
			if first and not (first.name == "add" and c.name == "add") then error(bad("More than one kind of change")); end
			local attr = {};
			local allowed = c.name == "add" and { "jid", "history" } or (c.name == "remove" or c.name == "owner") and { "jid" } or {};
			for _, name in ipairs(allowed) do attr[name] = c.attr[name]; end
			if (c.name == "add" or c.name == "remove" or c.name == "owner") and not (attr.jid and mail.is_account(attr.jid)) then
				error(bad("Invalid 'jid' in <"..c.name.."/>"));
			end
			request.changes[#request.changes+1] = { name = c.name, attr = attr };
		elseif c.name == "to" then
			local jid = c.attr.jid;
			if not jid or not mail.is_account(jid) then error(bad("Invalid 'jid' in <to/>")); end
			if listed[jid] then error(bad("Recipient is listed twice")); end
			listed[jid] = true;
			request.to[#request.to+1] = { jid = jid };
		elseif c.name == "data" and el.name == "post" and not request.data then
			request.data = mail.parse_data(c);
			request.key, request.key_hash = mail.canonical(c.attr.key), c.attr["key-hash"];
		elseif c.name == "file" and el.name == "post" then
			request.files[#request.files+1] = mail.parse_data(c);
		else
			error(bad("Unexpected <"..c.name.."/>"));
		end
	end
	return request;
end

local function parse_post(el, from)
	local request = parse_request(el, from);
	if not request.data or not request.key or #base64.decode(request.key) ~= 40 or not mail.is_hash(request.key_hash) then
		error(bad("The letter, its wrapped key or its key hash is missing"));
	end
	if not request.gid then error(bad("'group-id' and 'epoch' are missing")); end
	if #request.to == 0 then error(bad("No recipients")); end
	if #request.files > max_files then error(mkerr("modify", "policy-violation", nil, "Too many files")); end
	return request;
end

local function find_letter(thread, author, hash)
	for id, entry in pairs(thread.entries) do
		if entry.data == hash and entry.author == author then return id; end
	end
end

-- Checks a <start/>, and returns the thread as it will be, or the ID of the entry if it was accepted before.
-- 'request.data' is absent if the letter is only being prepared.
local function plan_start(request, node, topic)
	local from = request.from;
	local members, owner = {}, nil;
	if request.side then
		local main, own = thread_for(topic, nil, from);
		local existing = topic.data.threads[request.side];
		if existing then
			local id = request.data and member_of(existing, from) and find_letter(existing, from, request.data.sha256);
			if id then return nil, id; end
			error(mkerr("cancel", "conflict", elem("address-taken")));
		elseif (taken:get(node) or { sides = {} }).sides[request.side] then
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
		local id = request.data and member_of(main, from) and find_letter(main, from, request.data.sha256);
		if id then return nil, id; end
	end
	if topic or taken:get(node) then error(mkerr("cancel", "conflict", elem("address-taken"))); end
	if not node:match("^[a-z0-9]+$") or #node ~= 20 then error(mkerr("modify", "jid-malformed", nil, "The address has to consist of 20 characters from a to z and 0 to 9")); end
	if not may_start(from) then error(mkerr("auth", "forbidden")); end
	if #request.to > max_members then error(mkerr("modify", "policy-violation", nil, "Too many members")); end

	if not request.to[1] or request.to[1].jid ~= from then error(bad("The author comes first")); end
	for i, to in ipairs(request.to) do members[i] = { jid = to.jid }; end
	owner = from;
	return new_thread(members, owner);
end

-- Checks a request to post or to prepare. Returns a table with
--   topic    if it exists
--   existing the ID of the entry if the same letter was accepted before, and nothing else then
--   members  the members after the change
--   apply()  changes the thread, and returns the topic and what append() needs
local function plan(request, node)
	local topic, from = get_topic(node), request.from;
	local change = request.changes[1];
	if change and change.name == "start" then
		local thread, id = plan_start(request, node, topic);
		if id then return { topic = topic, existing = id }; end
		return { topic = topic, members = thread.members, apply = function ()
			topic = topic or new_topic(node);
			topic.data.threads[request.side or "main"] = thread;
			return topic, {};
		end };
	end

	local side = request.side or "main";
	local thread, author = thread_for(topic, request.side, from);
	local id = request.data and find_letter(thread, from, request.data.sha256);
	if id then return { topic = topic, existing = id }; end

	local members, owner, ended, new_part, removed, reading = thread.members, thread.owner, thread.ended, nil, nil, {};
	if not change then
		if side ~= "main" and #members < 2 then error(mkerr("cancel", "not-allowed", nil, "Nobody else is left")); end
	elseif side ~= "main" then
		error(bad("Not possible in a side thread"));
	elseif change.name == "add" then
		members = {};
		for i, member in ipairs(thread.members) do members[i] = member; end
		for _, add in ipairs(request.changes) do
			local jid, history = add.attr.jid, add.attr.history;
			if not history then error(bad("'history' is missing")); end
			if history ~= "none" and history ~= "all" then error(unsupported("This value of 'history' is not supported")); end
			if member_of({ members = members }, jid) then error(members_changed(topic, thread)); end
			if history == "none" then new_part = new_part or random_part(); end
			members[#members+1] = { jid = jid, since = history == "none" and new_part or history == "all" and author.since or nil };
			if history == "all" then reading[#reading+1] = members[#members]; end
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
	end
	if request.data and not same_list(request.to, members) then error(members_changed(topic, thread)); end

	return { topic = topic, members = members, apply = function ()
		thread.members, thread.owner, thread.ended = members, owner, ended;
		if removed then thread.positions[removed], topic.data.reached[removed] = nil, nil; end
		return topic, { new_part = new_part ~= nil, part = new_part, removed = removed, reading = reading };
	end };
end

-- Queues what came before for members who were added with all earlier letters. What we lack is noted,
-- and the client of whoever has added them supplies it.
local function deliver_earlier(topic, thread, members, before)
	for _, member in ipairs(members) do
		local list, id = {}, before;
		while id and visible(thread.entries[id], member) do
			table.insert(list, 1, id);
			id = thread.entries[id].prev;
		end
		for _, earlier in ipairs(list) do
			if is_lost(topic, thread, earlier) then
				thread.owed[earlier] = thread.owed[earlier] or {};
				thread.owed[earlier][member.jid] = true;
			else
				enqueue(thread, member.jid, earlier, "letter");
			end
		end
	end
end

local function posted(topic, side, id, from)
	local thread = topic.data.threads[side];
	local reply, missing = record_element("posted", topic, id), st.stanza("history-missing");
	local list, member = {}, member_of(thread, from);
	for lost in pairs(thread.owed) do
		if member and visible(thread.entries[lost], member) then list[#list+1] = lost; end
	end
	table.sort(list, function (a, b) return thread.entries[a].order > thread.entries[b].order; end);
	for _, lost in ipairs(list) do missing:tag("missing", { entry = lost }):up(); end
	return list[1] and reply:add_child(missing) or reply;
end

local handlers = {};

handlers["set:prepare"] = function (el, from, node)
	limit("prepare", from, letters_per_minute * 2, 60);
	local request = parse_request(el, from);
	request.device = el.attr.device;
	if not mail.is_id(request.device) then error(bad("Invalid 'device'")); end
	local planned = plan(request, node);
	local side = request.side or "main";
	local reply = elem("prepared");
	local thread = planned.topic and planned.topic.data.threads[side];
	if thread then reply:add_child(record_element("prepared", planned.topic, thread.last).tags[1]); end
	local jids = groups.members_of(planned);
	return groups.prepare(node, node.."@"..host, request, jids, function (account)
		-- An account server that has got an entry knows this topic
		local topic = get_topic(node);
		return not (topic and topic.data.reached[account]) and from or nil;
	end, function () return get_topic(node); end, reply);
end

local function post(el, from, node)
	local request = parse_post(el, from);
	limit("post", from, letters_per_minute, 60);
	local side = request.side or "main";
	local planned = plan(request, node);
	if planned.existing then return posted(planned.topic, side, planned.existing, from); end
	if request.changes[1] and request.changes[1].name == "start" and not request.side then limit("start", from, topics_per_hour, 3600); end

	return groups.read_post(el):next(function (mls)
		request.mls = mls;
		return mail.collect(request.data, request.files, max_letter, max_file);
	end):next(function (held)
		-- Something may have changed while files were fetched. From here on, nothing waits any more, so that
		-- the letter and the commit are accepted together or not at all.
		local ok, outcome = pcall(function ()
			planned = plan(request, node);
			return not planned.existing and groups.check(planned.topic, node, node.."@"..host, request, groups.members_of(planned));
		end);
		if not ok or planned.existing then
			mail.drop(held);
			if not ok then error(outcome); end
			return posted(planned.topic, side, planned.existing, from);
		end
		local topic, what = planned.apply();
		local id;
		change_topic(topic, function ()
			local thread = topic.data.threads[side];
			what.author, what.changes, what.held, what.key, what.key_hash, what.mls = from, request.changes, held, request.key, request.key_hash, outcome;
			what.recipients_too = what.removed and { what.removed } or nil;
			local before = thread.last;
			id = append(topic, side, what);
			deliver_earlier(topic, thread, what.reading or {}, before);
			if what.removed then leave_sides(topic, what.removed, from); end
			save(topic);
		end);
		topics[node] = topic;
		recent:set(node, topic);
		deliver_all(topic);
		return posted(topic, side, id, from);
	end);
end

handlers["set:post"] = function (el, from, node)
	return promise.resolve():next(function () return post(el, from, node); end):next(nil, function (e)
		if el:get_child("commit", groups.xmlns) then groups.refused(node, el.attr.side or "main", from); end
		return promise.reject(e);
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
		reply:add_child(mail.entry_element(item, item_key(topic, id), "letter"));
		count, id = count + 1, entry.prev;
	end
	return reply;
end

-- The receipt is encrypted (section 9.5). The service can only count the versions.
local receipt_sizes = {};
for _, size in ipairs { 512, 1024, 2048, 4096, 8192, 16384 } do receipt_sizes[12 + size + 16] = true; end

handlers["set:position"] = function (el, from, node)
	local topic = get_topic(node);
	local thread, member = thread_for(topic, el.attr.side, from);
	local version, epoch = tonumber(el.attr.version), tonumber(el.attr.epoch);
	local gid = el.attr["group-id"] and mail.canonical(el.attr["group-id"]);
	local data = mail.decode(el:get_text());
	if not version or version < 1 or version % 1 ~= 0 or not epoch or epoch < 0 or epoch % 1 ~= 0
	or not gid or not data or not receipt_sizes[#data] then
		error(bad("Invalid receipt"));
	end
	local old = thread.positions[from];
	if version ~= (old and old.version or 0) + 1 then
		error(mkerr("cancel", "conflict", old and position_element(thread, from, member)));
	end
	local position = position_of(thread, from);
	position.version, position.gid, position.epoch, position.data = version, gid, epoch, base64.encode(data);
	save_soon(topic);
	tell_position(topic, el.attr.side or "main", from);
	return true;
end

-- The thread with this entry with a letter, if the member may know of it
local function thread_of_entry(topic, jid, id)
	for side, thread in pairs(topic.data.threads) do
		if thread.entries[id] then
			local member = member_of(thread, jid);
			if member and thread.entries[id].data and visible(thread.entries[id], member) then return thread, side; end
		end
	end
	error(unknown());
end

-- From the member's own server: what a device has confirmed, and what none will (section 9.5)
handlers["set:delivered"] = function (el, from, node, sender)
	if sender ~= from then error(mkerr("auth", "forbidden")); end -- not for clients
	local topic = get_topic(node);
	if not topic then error(unknown()); end
	local missing = each(el, "missing");
	if #missing > 1000 or not el.attr.entry and not missing[1] then error(bad("Invalid <delivered/>")); end
	local changed = {};
	-- Everything is checked before anything is changed
	local thread, side = nil, nil;
	if el.attr.entry then thread, side = thread_of_entry(topic, from, el.attr.entry); end
	local lost = {};
	for i, m in ipairs(missing) do
		local other, other_side = thread_of_entry(topic, from, m.attr.entry);
		lost[i] = { other, other_side, m.attr.entry };
	end
	if thread and set_delivered(thread, from, el.attr.entry) then changed[side] = true; end
	for _, item in ipairs(lost) do
		if add_undelivered(item[1], from, item[3]) then changed[item[2]] = true; end
	end
	if next(changed) then save_soon(topic); end
	for changed_side in pairs(changed) do tell_position(topic, changed_side, from); end
	return true;
end

-- From a member's client: it has got a letter after all
handlers["set:obtained"] = function (el, from, node)
	local topic = get_topic(node);
	if not topic then error(unknown()); end
	local id = el.attr.entry;
	local thread, side = thread_of_entry(topic, from, id);
	local position = position_of(thread, from);
	for i, other in ipairs(position.undelivered or {}) do
		if other == id then
			table.remove(position.undelivered, i);
			if not position.undelivered[1] then position.undelivered = nil; end
			set_delivered(thread, from, id);
			save_soon(topic);
			tell_position(topic, side, from);
			break;
		end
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

local asked = cache.new(20000); -- when a member has asked for an entry

handlers["set:wanted"] = function (el, from, node)
	limit("wanted", from, 60, 60);
	local topic = get_topic(node);
	local side = el.attr.side;
	local thread, member = thread_for(topic, side, from);
	local list = each(el, "missing");
	if #list == 0 or #list > 100 then error(bad("Between 1 and 100 entries")); end
	local ids = {};
	for _, missing in ipairs(list) do
		local id = missing.attr.entry;
		if not mail.is_hash(id) then error(bad("Invalid <missing/>")); end
		if not visible(thread.entries[id], member) then error(unknown()); end
		if not thread.entries[id].data then error(bad("There is no letter in this entry")); end
		ids[#ids+1] = id;
	end
	local new = {};
	for _, id in ipairs(ids) do
		local name = node.." "..(side or "main").." "..from.." "..id;
		if now() - (asked:get(name) or 0) >= 86400 then
			asked:set(name, now());
			new[#new+1] = id;
		end
	end
	local lost = {};
	for _, id in ipairs(new) do lost[id] = is_lost(topic, thread, id) and "missing" or nil; end
	for _, other in ipairs(thread.members) do
		local wanted = elem("wanted", { jid = from, side = side });
		for _, id in ipairs(new) do
			if visible(thread.entries[id], other) then wanted:tag("missing", { entry = id, letter = lost[id] }):up(); end
		end
		if other.jid ~= from and wanted.tags[1] then
			module:send(st.message({ type = "headline", from = topic.jid, to = other.jid }):add_child(wanted));
		end
	end
	return true;
end

handlers["set:supply"] = function (el, from, node)
	thread_for(get_topic(node), nil, from);
	local work = promise.resolve();
	for _, entry_el in ipairs(each(el, "entry")) do
		local entry = mail.parse_entry(entry_el);
		local function needed()
			local topic = get_topic(node);
			local thread = thread_for(topic, entry.record.side, from);
			-- As we know the ID, the record is one of ours, and what agrees with it is genuine
			if not thread.entries[entry.id] then error(mkerr("cancel", "not-acceptable", nil, "Not an entry of this topic")); end
			return is_lost(topic, thread, entry.id) and mail.is_complete(entry), topic, thread;
		end
		work = work:next(function ()
			if not needed() then return; end
			return mail.collect(entry.data, entry.files, max_letter, max_file):next(function (held)
				local ok, still, topic, thread = pcall(needed);
				if not ok or not still then
					mail.drop(held);
					if not ok then error(still); end
					return;
				end
				local old = get_item(topic, entry.id);
				if old then mail.release_all(old, item_key(topic, entry.id)); end
				set_item(topic, entry.id, { record = entry.raw, data = held.data, files = held.files });
				mail.keep(held, item_key(topic, entry.id));
				for jid in pairs(thread.owed[entry.id] or {}) do
					if member_of(thread, jid) then enqueue(thread, jid, entry.id, "letter"); end
				end
				thread.owed[entry.id] = nil;
				topic.data.last = now();
				save(topic);
				deliver_all(topic);
			end);
		end);
	end
	return work:next(function () return true; end);
end

module:hook("iq/bare", function (event)
	local stanza = event.stanza;
	local el = stanza.tags[1];
	if (stanza.attr.type ~= "get" and stanza.attr.type ~= "set") or not el then return; end
	local handler = el.attr.xmlns == xmlns_mail and handlers[stanza.attr.type..":"..el.name];
	if not handler then return; end
	return mail.handler(function ()
		return handler(el, jid_bare(stanza.attr.from), (jid_split(stanza.attr.to)), stanza.attr.from);
	end)(event);
end);

module:hook("iq-get/host/"..xmlns_mail..":limits", mail.handler(function ()
	return elem("limits", {
		retention = int(math.floor(retention_days)), delivery = int(math.floor(delivery_days));
		["max-letter"] = int(max_letter), ["max-file"] = int(max_file), ["max-members"] = int(max_members);
	});
end));

module:hook("iq-get/host/"..xmlns_mail..":signing-keys", mail.handler(function ()
	local reply = elem("signing-keys");
	for _, key in ipairs(keys) do
		reply:text_tag("signing-key", key.public, { id = key.id, from = datetime.datetime(key.from), ["until"] = key.until_ and datetime.datetime(key.until_) or nil });
	end
	return reply;
end));

-- Requests to the Delivery Service of a thread, at the bare JID or with the ID of a side thread as the resource
local mls_requests = { ["get:state"] = true, ["get:commits"] = true, ["set:commit"] = true };
local function handle_mls(event)
	local origin, stanza = event.origin, event.stanza;
	local el = stanza.tags[1];
	if not el or el.attr.xmlns ~= groups.xmlns or (stanza.attr.type ~= "get" and stanza.attr.type ~= "set") then return; end
	local node, _, side = jid_split(stanza.attr.to);
	local ok, err = pcall(function ()
		if side and not mail.is_side(side) then error(unknown()); end
		local topic = get_topic(node);
		thread_for(topic, side, jid_bare(stanza.attr.from));
		if not mls_requests[stanza.attr.type..":"..el.name] then error(mkerr("cancel", "feature-not-implemented")); end
		if el.name ~= "state" then return groups.group(topic, side or "main"):handle_request(origin, stanza); end
		groups.before_state(topic, side or "main"):next(function ()
			topic = get_topic(node); -- may have changed in the meantime
			thread_for(topic, side, jid_bare(stanza.attr.from));
			groups.group(topic, side or "main"):handle_request(origin, stanza);
		end):next(nil, function (e) mail.send_error(origin, stanza, e); end);
	end);
	if not ok then mail.send_error(origin, stanza, err); end
	return true;
end
module:hook("iq/bare", handle_mls);
module:hook("iq/full", handle_mls);

module:hook("iq-set/host/"..groups.xmlns..":devices-changed", mail.handler(function (_, stanza)
	if not mail.is_account(stanza.attr.from) then error(mkerr("auth", "forbidden")); end
	if not groups.devices_changed(stanza.attr.from) then error(unknown()); end
	return true;
end));

-- Regular work --------------------------------------------------------------------------------

local function all_nodes()
	local nodes = {};
	for node in states:users() do nodes[#nodes+1] = node; end
	return nodes;
end

module:daily("Delete old mail topics", function ()
	if signing_key_days > 0 and now() - keys[1].from > signing_key_days * 86400 then new_signing_key(); end
	local used = {};
	for _, node in ipairs(all_nodes()) do
		local topic = get_topic(node);
		if topic then groups.tidy(topic); end
		for _, member in ipairs(topic and topic.data.threads.main.members or {}) do used[member.jid] = true; end
		if topic and now() - topic.data.last > retention_days * 86400 then
			local waiting = false;
			for _, thread in pairs(topic.data.threads) do waiting = waiting or next(thread.out) ~= nil; end
			if not waiting then delete_topic(topic); end
		end
	end
	groups.release_unused(used);
end);

-- What was not delivered before a restart
module:add_timer(module:get_option_number("mail_service_startup_delay", 10), function ()
	for _, node in ipairs(all_nodes()) do
		local topic = get_topic(node);
		if topic then deliver_all(topic); end
	end
end);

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
