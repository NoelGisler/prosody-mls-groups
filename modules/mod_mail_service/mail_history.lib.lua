-- Mail History (urn:xmpp:mail-history:0), the part of the mail service
--
-- Lets members revive a deleted topic, or continue one of another service. mod_mail_service loads this, except with mail_service_history = false, and passes what both need in 'core'.

local base64 = require "util.encodings".base64;
local now = os.time;

local host = module.host;
local mail = module:require "mod_mail_service/mail_common";
local xmlns_history, mkerr, bad, unknown = mail.xmlns_history, mail.error, mail.bad, mail.unknown;
local child, history_el = mail.child, mail.history_el;

return function (core)

local native, keys, topics, recent, lines = core.native, core.keys, core.topics, core.recent, core.lines;
local get_topic, new_topic, save, new_thread, append = core.get_topic, core.new_topic, core.save, core.new_thread, core.append;
local member_of, thread_for, without, same_list = core.member_of, core.thread_for, core.without, core.same_list;
local add_foreign, deliver_all = core.add_foreign, core.deliver_all;

module:add_feature(xmlns_history);

local function is_own_signature(data, signature)
	for _, key in ipairs(keys) do
		if native.verify(key.certificate, data, signature) then return true; end
	end
	return false;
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

-- Reviving ----------------------------------------------------------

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
