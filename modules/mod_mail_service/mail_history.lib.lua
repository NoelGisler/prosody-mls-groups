-- Mail History (urn:xmpp:mail-history:0), the part of the mail service
--
-- Lets members hand over earlier letters, and revive or continue topics. mod_mail_service
-- loads this, except with mail_service_history = false, and passes what both need in 'core'.

local promise = require "util.promise";
local base64 = require "util.encodings".base64;
local now = os.time;

local host = module.host;
local mail = module:require "mod_mail_service/mail_common";
local xmlns_history, mkerr, bad, unknown = mail.xmlns_history, mail.error, mail.bad, mail.unknown;
local child, each, history_el = mail.child, mail.each, mail.history_el;

return function (core)

local native, keys, topics, recent, lines = core.native, core.keys, core.topics, core.recent, core.lines;
local max_letter, max_file = core.max_letter, core.max_file;
local get_topic, new_topic, save, new_thread, append = core.get_topic, core.new_topic, core.save, core.new_thread, core.append;
local member_of, thread_for, visible, since_set = core.member_of, core.thread_for, core.visible, core.since_set;
local without, same_list, members_changed = core.without, core.same_list, core.members_changed;
local item_key, get_item, set_item = core.item_key, core.get_item, core.set_item;
local enqueue, deliver_all = core.enqueue, core.deliver_all;

module:add_feature(xmlns_history);

local function is_own_signature(data, signature)
	for _, key in ipairs(keys) do
		if native.verify(key.certificate, data, signature) then return true; end
	end
	return false;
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

-- Requests to post ------------------------------------------------------------------------------

local extension = { handlers = {} };
local handlers = extension.handlers;

-- Takes what this document adds from a <post/>. Returns nothing for an element it doesn't know.
function extension.parse(el, request)
	if el.attr.xmlns ~= xmlns_history or el.name ~= "continues" and el.name ~= "objection" then return; end
	if request.others[1] then error(bad("More than one <"..el.name.."/>")); end
	local attr;
	if el.name == "continues" then
		attr = { xmlns = xmlns_history, topic = el.attr.topic, entry = el.attr.entry };
		local entry_el = child(el, "entry");
		-- The members, their order and the owner come from the last record of the old topic
		local old = entry_el and mail.parse_entry(entry_el);
		if not (old and old.signature and attr.topic and old.id == attr.entry and old.record.topic == attr.topic and not old.record.side) then
			error(bad("To continue a topic, its last record has to be included with its signature"));
		end
		request.continues = old;
	else
		attr = { xmlns = xmlns_history, entry = el.attr.entry, service = el.attr.service, fingerprint = el.attr.fingerprint };
		if not (attr.entry and mail.is_hash(attr.entry) or attr.service and (attr.fingerprint or ""):match("^%x+$")) then error(bad("Invalid objection")); end
		request.objection = attr;
	end
	request.others[1] = { name = el.name, attr = attr };
	return true;
end

-- Whether it fits the rest of the request
function extension.check(request)
	local change = request.changes[1];
	if request.continues and (request.side or not change or change.name ~= "start") then error(bad("<continues/> belongs to the start of a topic")); end
	if request.objection and (request.side or change) then error(bad("An objection can't be combined with a change or a side thread")); end
end

function extension.continued_members(request)
	local old = request.continues.record;
	if not mail.has_member(old, request.from) then error(mkerr("auth", "forbidden")); end
	if not old.owner or not same_list(request.to, old.members) then error(bad("The recipients have to be the members in the old record")); end
	return old.members, old.owner;
end

-- After the record of a letter was created
function extension.posted(topic, request)
	local thread = topic.data.threads.main;
	if request.continues then add_foreign(topic, "main", request.continues, nil, 0); end
	local named = request.objection and request.objection.entry;
	if named and not thread.entries[named] then thread.wanted[named] = 0; end
end

-- Handing over, supplying and reviving ----------------------------------------------------------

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
	local list = each(el, "key", mail.xmlns_history);
	if #list == 0 or #list > 100 then error(bad("Between 1 and 100 keys")); end
	local packets, missing = {}, history_el("history-missing");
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
		error(mkerr("cancel", "not-acceptable", history_el("unverifiable")));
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
	if not last then error(mkerr("cancel", "not-acceptable", history_el("unverifiable"))); end
	if last ~= entry.id then error(mkerr("cancel", "conflict", history_el("outdated"))); end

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

for directory in module:get_option_set("mail_service_directories", {}) do
	local function register(tries)
		mail.send_iq("set", host, directory, history_el("register-service")):next(function ()
			module:log("info", "Registered with the key directory %s", directory);
		end, function (e)
			module:log(tries == 1 and "warn" or "debug", "Could not register with the key directory %s: %s", directory, type(e) == "table" and e.condition or e);
			if tries < 100 then module:add_timer(mail.backoff(tries), function () register(tries + 1); end); end
		end);
	end
	module:add_timer(5, function () register(1); end);
end

return extension;

end
