-- Account-Based Group Chat (urn:xmpp:groups:0), account server
--
-- Keeps the list of an account's groups, receives and archives their entries,
-- fetches what is missing, and answers for the account. Load it on a VirtualHost.

local st = require "util.stanza";
local jid_bare = require "util.jid".bare;
local jid_split = require "util.jid".split;
local jid_prep = require "util.jid".prep;
local jid_resource = require "util.jid".resource;
local datetime = require "util.datetime";
local promise = require "util.promise";
local throttle = require "util.throttle";
local cache = require "util.cache";
local rostermanager = require "core.rostermanager";
local user_exists = require "core.usermanager".user_exists;
local new_id = require "util.id".medium;
local now = os.time;

local host = module.host;
local bare_sessions = prosody.bare_sessions;

local xmlns_groups = "urn:xmpp:groups:0";
local xmlns_mls = "urn:xmpp:mls:0";
local xmlns_mam = "urn:xmpp:mam:2";
local xmlns_sid = "urn:xmpp:sid:0";
local xmlns_retract = "urn:xmpp:message-retract:1";

module:depends("mls");
module:depends("mam");

local request_timeout = module:get_option_number("account_groups_timeout", 60);
local offers_per_hour = module:get_option_number("account_groups_offers_per_hour", 20);
local max_invitations = module:get_option_number("account_groups_max_invitations", 100);

local store = module:open_store("account_groups");
local seq_store = module:open_store("account_group_seq");
local expiry_store = module:open_store("account_group_expiry"); -- by user: { [group JID] = time of the first message that expires }
local archive = module:open_store(module:get_option_string("archive_store", "archive"), "archive");

module:hook("account-disco-info", function (event)
	(event.reply or event.stanza):tag("feature", { var = "urn:xmpp:groups:account:0" }):up();
end);

-- State ------------------------------------------------------------------------

-- { ver = n, groups = { [jid] = { status, name, inviter, expires, settings, ver, time } },
--   gone = { [jid] = ver }, leaving = { [jid] = true } }
local function load(username)
	local data = store:get(username) or {};
	data.ver = data.ver or 0;
	data.groups, data.gone, data.leaving = data.groups or {}, data.gone or {}, data.leaving or {};
	return data;
end

local function save(username, data)
	local ok, err = store:set(username, data);
	if not ok then error("Could not store the groups of "..username..": "..tostring(err)); end
end

local function group_element(jid, group)
	local el = st.stanza("group", { xmlns = xmlns_groups, jid = jid, status = group.status, name = group.name });
	if group.status == "invited" then
		el.attr.inviter = group.inviter;
		el.attr.expires = group.expires and datetime.datetime(group.expires);
	end
	if group.status == "member" then
		el:tag("settings");
		if group.settings then
			for _, child in ipairs(st.deserialize(group.settings).tags) do el:add_child(child); end
		end
		el:up();
	end
	return el;
end

local function interested_sessions(username)
	local list = {};
	local user = bare_sessions[username.."@"..host];
	for _, session in pairs(user and user.sessions or {}) do
		if session.groups_interested then list[#list+1] = session; end
	end
	return list;
end

-- Tells the clients about one entry of the list
local function push(username, data, jid)
	local group = data.groups[jid] or { status = "none" };
	local bare = username.."@"..host;
	for _, session in ipairs(interested_sessions(username)) do
		session.send(st.message({ type = "headline", from = bare, to = session.full_jid, id = new_id() })
			:tag("groups", { xmlns = xmlns_groups, ver = ("%d"):format(data.ver), partial = "true" })
				:add_child(group_element(jid, group)));
	end
end

-- Adds, changes or (with nil) drops an entry
local function set_group(username, jid, group)
	local data = load(username);
	if not group and not data.groups[jid] then return data; end
	data.ver = data.ver + 1;
	data.groups[jid] = group;
	if group then
		group.ver = data.ver;
		if group.status == "member" then group.time = group.time or now(); end
		data.gone[jid] = nil;
	else
		data.gone[jid] = data.ver;
		local seqs = seq_store:get(username) or {};
		seqs[jid] = nil;
		seq_store:set(username, seqs);
	end
	save(username, data);
	push(username, data, jid);
	return data;
end

-- Drops invitations that have ended (section 8.7)
local function drop_expired(username)
	for jid, group in pairs(load(username).groups) do
		if group.status == "invited" and group.expires and group.expires <= now() then set_group(username, jid, nil); end
	end
end

-- Errors -------------------------------------------------------------------------

local function fail(origin, stanza, err_type, condition, text)
	origin.send(st.error_reply(stanza, err_type, condition, text));
	return true;
end

-- Passes on the error of another server
local function fail_with(origin, stanza, e)
	if type(e) == "table" and e.condition then
		return fail(origin, stanza, e.type or "cancel", e.condition, e.text);
	end
	module:log("error", "%s", e);
	return fail(origin, stanza, "wait", "internal-server-error");
end

local function guard(handler)
	return function (event)
		local ok, result = xpcall(handler, function (e)
			return type(e) == "table" and e or debug.traceback(tostring(e), 2);
		end, event);
		if ok then return result; end
		return fail_with(event.origin, event.stanza, result);
	end;
end

local function is_final(e)
	local condition = type(e) == "table" and e.condition;
	return condition == "item-not-found" or condition == "forbidden" or condition == "gone";
end

local function send_iq(username, to, iq_type, child)
	return module:send_iq(st.iq({ type = iq_type, from = username.."@"..host, to = to, id = new_id() }):add_child(child),
		nil, request_timeout):next(function (event)
			local reply = event.stanza;
			if reply.attr.type ~= "error" then return reply; end
			-- Replies from a host on this server end up here even if they are errors
			local err_type, condition, text = reply:get_error();
			return promise.reject({ type = err_type, condition = condition, text = text });
		end);
end

local function get_child(el, name)
	for _, child in ipairs(el.tags) do
		if child.name == name and (child.attr.xmlns == nil or child.attr.xmlns == xmlns_groups) then return child; end
	end
end

local function short_name(name)
	return name and name ~= "" and name:sub(1, 400) or nil;
end

-- Messages from groups that an answer is outstanding for: they can arrive first.
-- By "user group-jid", or "user service" while a group is being created.
local waiting = {};

local receive; -- function (username, jid, stanza)
local check_group; -- function (username, jid)

local function wait_for(username, jid)
	local key = username.." "..jid;
	local w = waiting[key] or { count = 0, queue = {} };
	w.count = w.count + 1;
	waiting[key] = w;
	return function ()
		w.count = w.count - 1;
		if w.count > 0 then return; end
		waiting[key] = nil;
		for _, stanza in ipairs(w.queue) do
			local from = stanza.attr.from;
			local group = load(username).groups[from];
			if group and group.status == "member" then receive(username, from, stanza); end
		end
	end
end

local function waiting_for(username, jid)
	return waiting[username.." "..jid] or waiting[username.." "..select(2, jid_split(jid))];
end

module:hook("mls-authorize-claim", function (event)
	local group = load(event.username).groups[event.from];
	if group then return group.status == "member" or waiting_for(event.username, event.from) ~= nil; end
	if waiting_for(event.username, event.from) then return true; end
end);

-- Receiving entries (section 10.3) -----------------------------------------------

local fetches = {}; -- by "user group": { queryid, results, buffer, tries }

local function tombstone(stanza)
	local entry = stanza:get_child("entry", xmlns_groups);
	local copy = st.stanza("message", { type = "groupchat", id = stanza.attr.id, from = stanza.attr.from, to = stanza.attr.to })
		:tag("entry", { xmlns = xmlns_groups, seq = entry and entry.attr.seq, deleted = "true" }):up();
	local sid = stanza:get_child("stanza-id", xmlns_sid);
	if sid then copy:add_child(st.clone(sid)); end
	return copy;
end

local function has_content(stanza)
	return stanza:get_child("encrypted", xmlns_mls) or stanza:get_child("body");
end

-- Replaces archived messages for which test(stanza) holds
local function delete_archived(username, query, test)
	local found = {};
	local iter, err = archive:find(username, query);
	if not iter then module:log("warn", "Could not search archive of %s: %s", username, err); return; end
	for id, stanza, when in iter do
		if not st.is_stanza(stanza) then stanza = st.deserialize(stanza); end
		if test(stanza, when) then found[#found+1] = { id, stanza }; end
	end
	for _, item in ipairs(found) do
		local ok, set_err = archive:set(username, item[1], tombstone(item[2]));
		if not ok then module:log("warn", "Could not delete message from archive of %s: %s", username, set_err); end
	end
end

-- Keeps the list up to date with what an entry says
local function inspect(username, jid, stanza)
	local entry = stanza:get_child("entry", xmlns_groups);
	local change = get_child(entry, "change");
	if change then
		local group = load(username).groups[jid];
		local info = get_child(change, "info");
		local name = info and get_child(info, "name");
		if name and group.name ~= short_name(name:get_text()) then
			group.name = short_name(name:get_text());
			set_group(username, jid, group);
		end
	end
	if tonumber(entry.attr.expire) and entry.attr.seq then
		local expiry = expiry_store:get(username) or {};
		if not expiry[jid] then
			expiry[jid] = now();
			expiry_store:set(username, expiry);
		end
	end
	local retract = stanza:get_child("retract", xmlns_retract);
	if retract and retract.attr.id and retract:get_child("moderated", "urn:xmpp:message-moderate:1") then
		delete_archived(username, { with = jid }, function (message)
			local sid = message:get_child_with_attr("stanza-id", xmlns_sid, "by", jid);
			return sid and sid.attr.id == retract.attr.id and has_content(message);
		end);
	end
end

-- Archives and delivers an entry by sending it through the normal processing again
local function process(username, jid, stanza, seq)
	if seq then
		local seqs = seq_store:get(username) or {};
		seqs[jid] = seq;
		seq_store:set(username, seqs);
	end
	inspect(username, jid, stanza);
	module:fire_event("message/bare", { origin = prosody.hosts[host], stanza = stanza, groups_checked = true });
end

local function last_seq(username, jid)
	return (seq_store:get(username) or {})[jid];
end

local function entry_seq(stanza)
	local entry = stanza:get_child("entry", xmlns_groups);
	return entry and tonumber(entry.attr.seq);
end

local fetch;

-- Processes what is in the buffer. Gaps up to the number 'skip' are final, others are fetched.
local function drain(username, jid, buffer, skip)
	local order = {};
	for seq in pairs(buffer) do order[#order+1] = seq; end
	table.sort(order);
	for _, seq in ipairs(order) do
		local last = last_seq(username, jid);
		local group = load(username).groups[jid];
		if not group or group.status ~= "member" then return; end
		if last and seq > last + 1 then
			if last + 1 > (skip or 0) then return fetch(username, jid, buffer); end
			module:log("warn", "Entries %d to %d of %s are lost for %s", last + 1, seq - 1, jid, username);
		end
		local stanza = buffer[seq];
		buffer[seq] = nil;
		if not last or seq > last then process(username, jid, stanza, seq); end
	end
end

-- Fetches the entries before the first one in the buffer, or up to 'last'
function fetch(username, jid, buffer, last)
	local key = username.." "..jid;
	local f = fetches[key];
	if f then
		for seq, stanza in pairs(buffer) do f.buffer[seq] = stanza; end
		return;
	end
	local first = last_seq(username, jid) + 1;
	if not last then
		for seq in pairs(buffer) do
			if not last or seq - 1 < last then last = seq - 1; end
		end
	end
	f = { queryid = new_id(), results = {}, buffer = buffer, tries = 0 };
	fetches[key] = f;
	module:log("info", "Fetching entries %d to %d of %s for %s", first, last, jid, username);

	local function finish()
		fetches[key] = nil;
		for seq, stanza in pairs(f.results) do f.buffer[seq] = f.buffer[seq] or stanza; end
		-- What the group didn't return does not exist any more
		drain(username, jid, f.buffer, last);
	end

	local function query(from)
		local el = st.stanza("query", { xmlns = xmlns_mam, queryid = f.queryid })
			:tag("x", { xmlns = "jabber:x:data", type = "submit" })
				:tag("field", { var = "FORM_TYPE", type = "hidden" }):text_tag("value", xmlns_mam):up()
				:tag("field", { var = "{"..xmlns_groups.."}first-seq" }):text_tag("value", ("%d"):format(from)):up()
				:tag("field", { var = "{"..xmlns_groups.."}last-seq" }):text_tag("value", ("%d"):format(last)):up():up();
		send_iq(username, jid, "set", el):next(function (reply)
			local fin = reply:get_child("fin", xmlns_mam);
			local highest = from - 1;
			for seq in pairs(f.results) do if seq > highest then highest = seq; end end
			if fin and fin.attr.complete ~= "true" and fin.attr.complete ~= "1" and highest >= from and highest < last then
				return query(highest + 1);
			end
			finish();
		end):next(nil, function (e)
			f.tries = f.tries + 1;
			module:log("warn", "Could not fetch entries of %s for %s: %s", jid, username, type(e) == "table" and e.condition or e);
			if is_final(e) or f.tries >= 5 then return finish(); end
			module:add_timer(30 * f.tries, function () query(from); end);
		end);
	end
	query(first);
end

function receive(username, jid, stanza)
	local seq = entry_seq(stanza);
	if not seq then return process(username, jid, stanza); end
	local last = last_seq(username, jid);
	if last and seq <= last then
		-- Received before. Our own message, repeated by the group because a client sent it
		-- twice, still confirms it to the clients.
		if stanza:get_child("entry", xmlns_groups).attr.actor == username.."@"..host then
			for _, session in ipairs(interested_sessions(username)) do session.send(stanza); end
		end
		return;
	end
	local f = fetches[username.." "..jid];
	if f then
		f.buffer[seq] = stanza;
	elseif last and seq > last + 1 then
		fetch(username, jid, { [seq] = stanza });
	else
		process(username, jid, stanza, seq);
	end
end

module:hook("message/bare", function (event)
	local origin, stanza = event.origin, event.stanza;
	if event.groups_checked then return; end
	local from, to = stanza.attr.from, stanza.attr.to;
	if not from or not to or jid_resource(from) or not from:find("@", 1, true) then return; end
	local username = jid_split(to);

	-- Results of our own archive queries
	local f = fetches[username.." "..from];
	local result = f and stanza:get_child("result", xmlns_mam);
	if result then
		local message = result.attr.queryid == f.queryid and result:find("{urn:xmpp:forward:0}forwarded/{jabber:client}message");
		if not message and result.attr.queryid == f.queryid then
			local forwarded = result:get_child("forwarded", "urn:xmpp:forward:0");
			for _, child in ipairs(forwarded and forwarded.tags or {}) do
				if child.name == "message" then message = child; end
			end
		end
		local seq = message and message.attr.from == from and entry_seq(message);
		if seq then
			message = st.clone(message);
			message.attr.xmlns, message.attr.to = nil, to;
			f.results[seq] = message;
		end
		return true;
	end

	if stanza.attr.type ~= "groupchat" then return; end
	if not user_exists(username, host) then return; end
	local group = load(username).groups[from];
	local w = waiting_for(username, from);
	if w and not (group and group.status == "member") then
		if #w.queue < 1000 then table.insert(w.queue, st.clone(stanza)); end
		return true;
	end
	if not group or group.status ~= "member" then
		return fail(origin, stanza, "cancel", "item-not-found");
	end
	if stanza:get_child("entry", xmlns_groups) then
		receive(username, from, st.clone(stanza));
	else
		module:log("warn", "Message without entry from %s", from);
	end
	return true;
end, 1);

module:hook("archive-should-store", function (event)
	local stanza = event.stanza;
	if stanza.attr.type ~= "groupchat" or not stanza.attr.from or jid_resource(stanza.attr.from) then return; end
	local entry = stanza:get_child("entry", xmlns_groups);
	if not entry then return; end
	event.reason = "group entry";
	return entry.attr.seq ~= nil or stanza:get_child("welcome", xmlns_mls) ~= nil;
end, 1);

-- After mod_mam, before the default routing
module:hook("message/bare", function (event)
	if not event.groups_checked then return; end
	for _, session in ipairs(interested_sessions((jid_split(event.stanza.attr.to)))) do session.send(event.stanza); end
	return true;
end, -0.3);

-- Compares our position with that of the group (section 10.4)
function check_group(username, jid)
	local seen = last_seq(username, jid);
	return send_iq(username, jid, "get", st.stanza("state", {
		xmlns = xmlns_groups, since = seen and ("%d"):format(seen) or nil;
	})):next(function (reply)
		local state = reply:get_child("state", xmlns_groups);
		local group = load(username).groups[jid];
		if not state or not group or group.status ~= "member" then return; end
		local info = get_child(state, "info");
		if info then
			local name = get_child(info, "name");
			name = short_name(name and name:get_text());
			if name ~= group.name then
				group.name = name;
				set_group(username, jid, group);
			end
		end
		local seq = tonumber(state.attr.seq);
		if not seq then return; end
		if not last_seq(username, jid) then
			-- Our first entry is the one that made us a member
			for member in state:childtags("member") do
				if member.attr.jid == username.."@"..host and tonumber(member.attr.since) then
					local seqs = seq_store:get(username) or {};
					seqs[jid] = tonumber(member.attr.since) - 1;
					seq_store:set(username, seqs);
				end
			end
		end
		local last = last_seq(username, jid);
		if last and last < seq and not fetches[username.." "..jid] then
			fetch(username, jid, {}, seq);
		end
	end):next(nil, function (e)
		if is_final(e) and e.condition ~= "gone" then
			local group = load(username).groups[jid];
			-- Between an accepted offer and the first entry, the group does not know us yet
			if group and group.status == "member" and (group.time or 0) < now() - 3600 and not waiting_for(username, jid) then
				module:log("info", "%s is not a member of %s any more", username, jid);
				set_group(username, jid, nil);
			end
			return;
		end
		module:log("info", "Could not check %s for %s: %s", jid, username, type(e) == "table" and e.condition or e);
	end);
end

local function each_member(callback)
	local users = {};
	for username in store:users() do users[#users+1] = username; end
	for _, username in ipairs(users) do
		for jid, group in pairs(load(username).groups) do
			if group.status == "member" then callback(username, jid, group); end
		end
	end
end

local check_queue = {};
local function check_all(domain)
	local idle = #check_queue == 0;
	each_member(function (username, jid)
		if not domain or select(2, jid_split(jid)) == domain then table.insert(check_queue, { username, jid }); end
	end);
	if not idle or #check_queue == 0 then return; end
	module:add_timer(1, function ()
		for _ = 1, 20 do
			local item = table.remove(check_queue);
			if not item then return; end
			check_group(item[1], item[2]);
		end
		return #check_queue > 0 and 1 or nil;
	end);
end
module:add_timer(module:get_option_number("account_groups_startup_check", 30), function () check_all(); end);
module:daily("Look for missing group entries", function () check_all(); end);

local recently_checked = cache.new(1000);
module:hook("s2sin-established", function (event)
	local domain = event.session.from_host;
	if not domain or (recently_checked:get(domain) or 0) > now() - 300 then return; end
	recently_checked:set(domain, now());
	module:add_timer(5, function () check_all(domain); end);
end);

-- Requests from clients (section 8) -------------------------------------------------

local client = {};

client["get:groups"] = function (origin, stanza, username, el)
	origin.groups_interested = true;
	drop_expired(username);
	local data = load(username);
	local known = tonumber(el.attr.ver);
	local partial = known and known <= data.ver and known > 0;
	local list = st.stanza("groups", { xmlns = xmlns_groups, ver = ("%d"):format(data.ver), partial = partial and "true" or nil });
	for jid, group in pairs(data.groups) do
		if not partial or group.ver > known then list:add_child(group_element(jid, group)); end
	end
	if partial then
		for jid, ver in pairs(data.gone) do
			if ver > known then list:add_child(group_element(jid, { status = "none" })); end
		end
	end
	origin.send(st.reply(stanza):add_child(list));
end

client["set:group"] = function (origin, stanza, username, el)
	local jid = jid_prep(el.attr.jid);
	local group = jid and load(username).groups[jid];
	if not group or group.status ~= "member" then return fail(origin, stanza, "cancel", "item-not-found"); end
	local settings = get_child(el, "settings");
	if not settings then return fail(origin, stanza, "modify", "bad-request"); end
	if #tostring(settings) > 10000 then return fail(origin, stanza, "modify", "not-acceptable", "Settings are too large"); end
	group.settings = st.preserialize(st.clone(settings));
	set_group(username, jid, group);
	origin.send(st.reply(stanza));
end

client["set:create"] = function (origin, stanza, username, el)
	local service = jid_prep(el.attr.service);
	if not service or service:find("[@/]") then return fail(origin, stanza, "modify", "bad-request", "Invalid service"); end
	local request = st.clone(el);
	request.attr.service = nil;
	local done = wait_for(username, service);
	send_iq(username, service, "set", request):next(function (reply)
		local created = reply:get_child("created", xmlns_groups);
		local jid = created and jid_prep(created.attr.jid);
		if not jid or select(2, jid_split(jid)) ~= service or not jid:find("@", 1, true) or jid_resource(jid) then
			return promise.reject({ type = "cancel", condition = "undefined-condition", text = "Invalid reply from the group service" });
		end
		local info = get_child(el, "info");
		local name = info and get_child(info, "name");
		set_group(username, jid, { status = "member", name = short_name(name and name:get_text()) });
		origin.send(st.reply(stanza):add_child(st.clone(created)));
	end):next(nil, function (e) fail_with(origin, stanza, e); end):next(done, done);
end

client["set:accept"] = function (origin, stanza, username, el)
	drop_expired(username);
	local jid = jid_prep(el.attr.group);
	local group = jid and load(username).groups[jid];
	if not group or group.status ~= "invited" then return fail(origin, stanza, "cancel", "item-not-found"); end
	local done = wait_for(username, jid);
	send_iq(username, jid, "set", st.stanza("accept", { xmlns = xmlns_groups, name = el.attr.name })):next(function ()
		set_group(username, jid, { status = "member", name = group.name });
		origin.send(st.reply(stanza));
		done();
		check_group(username, jid);
	end):next(nil, function (e)
		if is_final(e) then set_group(username, jid, nil); end -- withdrawn or expired
		done();
		fail_with(origin, stanza, e);
	end);
end

client["set:decline"] = function (origin, stanza, username, el)
	local jid = jid_prep(el.attr.group);
	local group = jid and load(username).groups[jid];
	if not group or group.status ~= "invited" then return fail(origin, stanza, "cancel", "item-not-found"); end
	set_group(username, jid, nil);
	origin.send(st.reply(stanza));
end

client["set:join"] = function (origin, stanza, username, el)
	local jid = jid_prep(el.attr.group);
	if not jid or not jid:find("@", 1, true) or jid_resource(jid) then return fail(origin, stanza, "modify", "bad-request"); end
	local before = load(username).groups[jid];
	if before and before.status == "member" then
		origin.send(st.reply(stanza):tag("joined", { xmlns = xmlns_groups, status = "member" }));
		return;
	end
	local done = wait_for(username, jid);
	send_iq(username, jid, "set", st.stanza("join", { xmlns = xmlns_groups, token = el.attr.token, name = el.attr.name })):next(function (reply)
		local joined = reply:get_child("joined", xmlns_groups);
		local status = joined and joined.attr.status == "member" and "member" or "requested";
		local current = load(username).groups[jid];
		if not (current and current.status == "member") then -- may have been approved already
			set_group(username, jid, { status = status, name = before and before.name });
		end
		origin.send(st.reply(stanza):tag("joined", { xmlns = xmlns_groups, status = status }));
		done();
		if status == "member" then check_group(username, jid); end
	end):next(nil, function (e)
		done();
		fail_with(origin, stanza, e);
	end);
end

local function send_leave(username, jid)
	send_iq(username, jid, "set", st.stanza("leave", { xmlns = xmlns_groups })):next(function () return true; end, is_final):next(function (done)
		if not done then return; end
		local data = load(username);
		data.leaving[jid] = nil;
		save(username, data);
	end):next(nil, function (e) module:log("error", "Leaving %s: %s", jid, e); end);
end

local function leave(username, jid)
	local data = set_group(username, jid, nil);
	data.leaving[jid] = true;
	save(username, data);
	send_leave(username, jid);
end

client["set:leave"] = function (origin, stanza, username, el)
	local jid = jid_prep(el.attr.group);
	if not jid or not load(username).groups[jid] then return fail(origin, stanza, "cancel", "item-not-found"); end
	origin.send(st.reply(stanza));
	leave(username, jid);
end

module:hourly("Repeat departures from groups", function ()
	local users = {};
	for username in store:users() do users[#users+1] = username; end
	for _, username in ipairs(users) do
		for jid in pairs(load(username).leaving) do send_leave(username, jid); end
	end
end);

-- Requests from groups ---------------------------------------------------------------

local from_group = {};

local offer_throttles = cache.new(10000);

local function is_blocked(username, jid)
	local list = module:open_store("blocklist"):get(username);
	if not list then return false; end
	local _, domain = jid_split(jid);
	return list[jid] or list[domain] or false;
end

local function trusts(username, inviter)
	if inviter == username.."@"..host then return true; end
	local roster = rostermanager.load_roster(username, host);
	local item = roster and roster[inviter];
	return item and (item.subscription == "both" or item.subscription == "to");
end

from_group["set:offer"] = function (origin, stanza, username, el)
	local jid = stanza.attr.from;
	local data = load(username);
	local group = data.groups[jid];
	local inviter = jid_prep(el.attr.inviter);
	inviter = inviter and jid_bare(inviter);
	local function reply(status)
		origin.send(st.reply(stanza):tag("offered", { xmlns = xmlns_groups, status = status }));
	end
	if is_blocked(username, jid) or inviter and is_blocked(username, inviter) then return reply("pending"); end

	local info = get_child(el, "info");
	local name = info and get_child(info, "name");
	name = short_name(name and name:get_text());
	if group and group.status == "member" then
		return reply("accepted");
	elseif group and group.status == "requested" or inviter and trusts(username, inviter) then
		data.leaving[jid] = nil;
		save(username, data);
		set_group(username, jid, { status = "member", name = name });
		return reply("accepted");
	end

	local limit = offer_throttles:get(username);
	if not limit then
		limit = throttle.create(offers_per_hour, 3600);
		offer_throttles:set(username, limit);
	end
	local expires = datetime.parse(el.attr.expires or "");
	if expires and expires <= now() then return reply("pending"); end
	local count = 0;
	for _, g in pairs(data.groups) do if g.status == "invited" then count = count + 1; end end
	if not group and (count >= max_invitations or not limit:poll(1)) then
		module:log("info", "Discarded an invitation of %s to %s", username, jid);
	else
		set_group(username, jid, { status = "invited", name = name, inviter = inviter, expires = expires });
	end
	return reply("pending");
end

from_group["set:removed"] = function (origin, stanza, username)
	set_group(username, stanza.attr.from, nil);
	origin.send(st.reply(stanza));
end

module:hook("iq/bare", guard(function (event)
	local origin, stanza = event.origin, event.stanza;
	local el = stanza.tags[1];
	if not el or el.attr.xmlns ~= xmlns_groups or (stanza.attr.type ~= "get" and stanza.attr.type ~= "set") then return; end
	local request = stanza.attr.type..":"..el.name;
	local username = stanza.attr.to and jid_split(stanza.attr.to) or origin.username;
	if not user_exists(username, host) then return fail(origin, stanza, "cancel", "item-not-found"); end

	if from_group[request] then
		if jid_resource(stanza.attr.from) or not stanza.attr.from:find("@", 1, true) then
			return fail(origin, stanza, "auth", "forbidden");
		end
		from_group[request](origin, stanza, username, el);
		return true;
	end
	if origin.type ~= "c2s" or origin.username ~= username or origin.host ~= host then
		return fail(origin, stanza, "auth", "forbidden");
	end
	if not client[request] then return fail(origin, stanza, "cancel", "feature-not-implemented"); end
	client[request](origin, stanza, username, el);
	return true;
end), 1);

-- Blocking a group's address amounts to leaving it (section 13)
module:hook("iq-set/self/urn:xmpp:blocking:block", function (event)
	local username = event.origin.username;
	local groups = load(username).groups;
	for item in event.stanza.tags[1]:childtags("item") do
		local jid = jid_prep(item.attr.jid);
		if jid and groups[jid] then
			if groups[jid].status == "invited" then set_group(username, jid, nil); else leave(username, jid); end
		end
	end
end, 1);

-- Maintenance --------------------------------------------------------------------------

module:hourly("Drop expired invitations to groups", function ()
	local users = {};
	for username in store:users() do users[#users+1] = username; end
	for _, username in ipairs(users) do drop_expired(username); end
end);

-- Each entry says when it expires, so this also works for groups that the user has left
module:hourly("Delete expired group messages", function ()
	local users = {};
	for username in expiry_store:users() do users[#users+1] = username; end
	for _, username in ipairs(users) do
		local expiry = expiry_store:get(username) or {};
		for jid, since in pairs(expiry) do
			local next_since;
			delete_archived(username, { with = jid, start = since - 1 }, function (message, when)
				local entry = message:get_child("entry", xmlns_groups);
				local expire = entry and has_content(message) and tonumber(entry.attr.expire);
				if not expire then return false; end
				if (datetime.parse(entry.attr.stamp or "") or when) + expire <= now() then return true; end
				next_since = next_since or when;
				return false;
			end);
			expiry[jid] = next_since;
		end
		expiry_store:set(username, next(expiry) and expiry or nil);
	end
end);

module:hook_global("user-deleted", function (event)
	if event.host ~= host then return; end
	for jid in pairs(load(event.username).groups) do
		send_iq(event.username, jid, "set", st.stanza("leave", { xmlns = xmlns_groups })):next(nil, function () end);
	end
	store:set(event.username, nil);
	seq_store:set(event.username, nil);
	expiry_store:set(event.username, nil);
end);
