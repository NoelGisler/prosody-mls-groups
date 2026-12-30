-- One-on-One Calls (urn:xmpp:calls:0), account server
--
--   VirtualHost "example.org"
--     modules_enabled = { "mls", "calls" }
--
-- Delivers the messages about calls to all devices of an account. If there is a LiveKit
-- server, it also hosts calls: it keeps track of who is in the call between two accounts,
-- and hands out access to LiveKit. The media are encrypted by the clients with keys from
-- the MLS group of the chat, so neither Prosody nor LiveKit can read them.

local st = require "util.stanza";
local jid_bare = require "util.jid".bare;
local jid_split = require "util.jid".split;
local jid_resource = require "util.jid".resource;
local datetime = require "util.datetime";
local cache = require "util.cache";
local rostermanager = require "core.rostermanager";
local user_exists = require "core.usermanager".user_exists;
local new_id = require "util.id".medium;
local now = os.time;

local host = module.host;
local bare_sessions = prosody.bare_sessions;
local xmlns_hints = "urn:xmpp:hints";

local mls = module:depends "mls";
local ds = module:require "mod_mls/mls_ds";
local lib = module:require "mod_calls/calls_host";
local xmlns_calls, mkerr, not_found, int = lib.xmlns, lib.error, lib.not_found, lib.int;

local ring_time = module:get_option_number("calls_ring_time", 45); -- fixed by the XEP, shorter only in tests
local allow_strangers = module:get_option_boolean("calls_allow_strangers", true);
local may_start = lib.limiter(module:get_option_number("calls_starts_per_hour", 30));
local stun_host = module:get_option_string("calls_stun_host");
local stun_port = module:get_option_number("calls_stun_port", 3478);
local hosting = lib.configure();

module:hook("account-disco-info", function (event)
	local reply = event.reply or event.stanza;
	reply:tag("feature", { var = xmlns_calls }):up();
	if hosting then reply:tag("feature", { var = xmlns_calls.."#host" }):up(); end
end);

local function has_blocked(username, jid)
	local list = module:open_store("blocklist"):get(username);
	local _, domain = jid_split(jid);
	return list ~= nil and (list[jid] or list[domain]) and true or false;
end

-- What Contact Permissions says about 'jid', or the roster as long as there is no list
local function contact_may(username, jid, flag)
	local allowed = module:fire_event("contact-permission", { username = username, jid = jid, flag = flag });
	if allowed ~= nil then return allowed; end
	local roster = rostermanager.load_roster(username, host);
	return roster ~= nil and roster[jid] ~= nil;
end

-- Hosting calls (sections 5 and 6) -----------------------------------------------------

-- Calls are kept by "username/other account", where the first one is the host. In addition to
-- what the library keeps, they have:
--   answered  time from which on both accounts were in the call
--   ringing   whether the caller knows that a device rings
--   hidden    whether our user has blocked the caller and is told nothing
local calls;

local function split_key(key)
	local username, other = key:match("^([^/]*)/(.*)$");
	return username.."@"..host, other, username;
end

-- Tells both accounts what build(with) returns
local function announce(key, call, build, hint, only)
	local jid, other = split_key(key);
	for account, with in pairs { [jid] = other, [other] = jid } do
		if not (account == jid and call.hidden) and (not only or account == only) then
			module:send(st.message({ type = "normal", id = new_id(), from = jid, to = account })
				:add_child(build(with)):tag(hint, { xmlns = xmlns_hints }):up());
		end
	end
end

local function has_both(call)
	local first;
	for _, p in pairs(call.participants) do
		if first and p.jid ~= first then return true; end
		first = p.jid;
	end
	return false;
end

local function start_ringing(key, call)
	module:add_timer(math.max(1, call.started + ring_time - now()), function ()
		if calls.calls[key] == call and not call.answered then calls:finish(key, { reason = "missed" }); end
	end);
end

if hosting then
	calls = lib.new {
		store = "calls";
		lease = module:get_option_number("calls_lease", 60);
		send = function (key, call, build) announce(key, call, build, "no-store"); end;
		is_over = function (call)
			if call.answered then return not has_both(call); end
			return next(call.participants) == nil;
		end;
		finished = function (key, call, how)
			if how.silent then return; end
			local reason = how.reason or how.lost and "lost" or not call.answered and "cancelled" or nil;
			local stamp = now();
			announce(key, call, function (with)
				return st.stanza("ended", {
					xmlns = xmlns_calls, with = with, call = call.id, actor = call.actor, media = call.media;
					stamp = datetime.datetime(stamp), reason = reason;
					duration = call.answered and int(math.max(0, stamp - call.answered)) or nil;
				});
			end, "store");
		end;
		loaded = function (key, call)
			if not call.answered then start_ringing(key, call); end
		end;
	};
end

local handlers = {};

handlers["set:join"] = function (r)
	local own_user = r.from == r.jid;
	if own_user and has_blocked(r.username, r.other) then
		return mkerr("cancel", "not-acceptable", nil, "You have blocked this account");
	end
	-- Whoever is not in charge of the MLS group can't check it
	local chat = mls.hosted_chat(r.username, r.other);
	r.address, r.may_send, r.mls = r.stanza.attr.from, true, chat and chat.data.gid;
	if stun_host then r.extra = st.stanza("stun", { xmlns = xmlns_calls, host = stun_host, port = int(stun_port) }); end

	function r.check(device)
		local username, domain = jid_split(r.from);
		if domain == host and mls.is_removed(username, device) then return lib.not_in_mls_group(); end
		return chat and lib.check_device(chat, r.from, device);
	end
	function r.may_start()
		if not own_user and not allow_strangers and not contact_may(r.username, r.from, "known") then return mkerr("auth", "forbidden"); end
		if not may_start(r.from) then return mkerr("wait", "resource-constraint", nil, "Too many calls"); end
	end
	function r.started(call)
		call.hidden = not own_user and has_blocked(r.username, r.from) or nil;
		start_ringing(r.key, call);
		return function ()
			announce(r.key, call, function (with)
				return st.stanza("started", {
					xmlns = xmlns_calls, with = with, call = call.id, actor = call.actor;
					stamp = datetime.datetime(call.started), media = call.media, ring = "true";
				});
			end, "store");
		end;
	end
	function r.joined(call)
		if own_user then call.hidden = nil; end
		if not call.answered and has_both(call) then call.answered = now(); end
	end
	return calls:join(r);
end

handlers["set:leave"] = function (r) return calls:leave(r); end

-- The call that rings at the account that sent the request
local function ringing_call(r)
	local call = calls:named(r.key, r.element);
	if not call or call.answered then return nil, not_found(); end
	if call.actor == r.from then return nil, mkerr("cancel", "not-allowed", nil, "This is your own call"); end
	return call;
end

handlers["set:decline"] = function (r)
	local call, err = ringing_call(r);
	if not call then return err; end
	r.origin.send(st.reply(r.stanza));
	calls:finish(r.key, { reason = "declined" });
end

handlers["set:ringing"] = function (r)
	local call, err = ringing_call(r);
	if not call then return err; end
	r.origin.send(st.reply(r.stanza));
	if call.ringing then return; end
	call.ringing = true;
	announce(r.key, call, function (with)
		return st.stanza("ringing", { xmlns = xmlns_calls, with = with, call = call.id });
	end, "no-store", call.actor);
end

handlers["get:call"] = function (r)
	r.origin.send(st.reply(r.stanza):add_child(lib.call_element(calls.calls[r.key], r.with)));
end

-- Before mod_blocklist, because blocked callers must not notice anything
module:hook("iq/bare", ds.guard(function (event)
	local origin, stanza = event.origin, event.stanza;
	local el = stanza.tags[1];
	if stanza.attr.type ~= "get" and stanza.attr.type ~= "set" or not el or el.attr.xmlns ~= xmlns_calls then return; end
	local username = stanza.attr.to and jid_split(stanza.attr.to) or origin.username;
	local handler = handlers[stanza.attr.type..":"..el.name];
	if not hosting or not user_exists(username, host) then
		return ds.send_error(origin, stanza, mkerr("cancel", "service-unavailable"));
	elseif not handler then
		return ds.send_error(origin, stanza, mkerr("cancel", "feature-not-implemented"));
	end

	-- 'with' is the other account from the point of view of the client
	local from, jid, with = jid_bare(stanza.attr.from), username.."@"..host, el.attr.with;
	local other;
	if from == jid then
		other = with ~= jid and with or nil;
		if other and jid_bare(other) ~= other then other = nil; end
	elseif with == jid then
		other = from;
	elseif with then
		return ds.send_error(origin, stanza, not_found()); -- a call between others
	end
	if not other or not other:find("@", 1, true) or not jid_resource(stanza.attr.from) then
		return ds.send_error(origin, stanza, lib.bad_request("Missing or wrong 'with'"));
	end
	local err = handler {
		origin = origin, stanza = stanza, element = el, from = from, with = with;
		username = username, jid = jid, other = other, key = username.."/"..other;
	};
	if err then ds.send_error(origin, stanza, err); end
	return true;
end), 101);

-- Removed devices (section 6.5) --------------------------------------------------------

if hosting then
	-- Later, so that nothing here can disturb what has caused the change
	module:hook("mls-chat-changed", function (event)
		local key = event.username.."/"..event.other;
		if not calls.calls[key] then return; end
		module:add_timer(0, function ()
			local chat = calls.calls[key] and mls.hosted_chat(event.username, event.other);
			local devices = chat and lib.mls_devices(chat);
			if devices then calls:drop_where(key, function (p) return lib.excluded(chat, devices, p); end); end
		end);
	end);

	module:hook("mls-devices-changed", function (event)
		local jid = event.username.."@"..host;
		module:add_timer(0, function ()
			local keys = {};
			for key in pairs(calls.calls) do keys[#keys+1] = key; end
			for _, key in ipairs(keys) do
				calls:drop_where(key, function (p) return p.jid == jid and mls.is_removed(event.username, p.device); end);
			end
		end);
	end);

	module:hook_global("user-deleted", function (event)
		if event.host ~= host then return; end
		local jid, keys = event.username.."@"..host, {};
		for key in pairs(calls.calls) do
			local first, second = split_key(key);
			if first == jid then
				keys[key] = { silent = true };
			elseif second == jid then
				keys[key] = {};
			end
		end
		for key, how in pairs(keys) do calls:finish(key, how); end
	end);
end

-- Delivery to our users (section 6.4) -----------------------------------------------------

local function call_child(stanza, name)
	return stanza.name == "message" and stanza:get_child(name, xmlns_calls) or nil;
end

-- An announcement of the host of a one-on-one call. Those of channels are entries of a space.
local function announcement(stanza)
	local t, from = stanza.attr.type or "normal", stanza.attr.from;
	if (t == "normal" or t == "chat") and from and from:find("@", 1, true) and not jid_resource(from) then return call_child(stanza); end
end

-- mod_blocklist would answer with an error, which tells the other side
module:hook("message/bare", function (event)
	local stanza = event.stanza;
	if not stanza.attr.to or not announcement(stanza) then return; end
	if has_blocked((jid_split(stanza.attr.to)), stanza.attr.from) then return true; end
end, 101);

module:hook("archive-should-store", function (event)
	if not announcement(event.stanza) then return; end
	event.reason = "call";
	return event.stanza:get_child("store", xmlns_hints) ~= nil;
end, 1);

-- One push notification for a call that rings. mod_cloud_notify would send one for each message.
local pushing = false;
local known_calls = cache.new(10000); -- "username call": was pushed or is over

local function push(username, stanza)
	local jid, from = username.."@"..host, stanza.attr.from;
	local ended = call_child(stanza, "ended");
	if ended and ended.attr.call then known_calls:set(username.." "..ended.attr.call, true); end
	local started = call_child(stanza, "started");
	if not started or not started.attr.call or not lib.bool(started.attr.ring) then return; end
	local with = started.attr.with;
	if not with or from ~= jid and from ~= with or started.attr.actor == jid then return; end
	-- Without the flag, the same push notification as for a message
	local important = contact_may(username, with, "calls");
	-- It could have been on its way for long. Some room for clocks that differ.
	local stamp = datetime.parse(started.attr.stamp or "");
	if not stamp or stamp < now() - ring_time - 15 then return; end
	local key = username.." "..started.attr.call;
	if known_calls:get(key) then return; end
	known_calls:set(key, true);
	pushing = important and "important" or "plain";
	local ok, err = pcall(module.fire_event, module, "cloud-notify-ping", { user = username });
	pushing = false;
	if not ok then module:log("error", "Could not send push notifications: %s", err); end
end

module:hook("cloud_notify/push", function (event)
	if pushing == "plain" then return; end
	if pushing then
		-- The same sign of importance as for a message with text, on which push services rely
		local form = event.notification_payload and event.notification_payload:get_child("x", "jabber:x:data");
		local field = form and form:get_child_with_attr("field", nil, "var", "last-message-body");
		if form and not field then
			field = st.stanza("field", { var = "last-message-body", type = "text-single" });
			form:add_direct_child(field);
		end
		if field and not field:get_child("value") then
			field:add_direct_child(st.stanza("value"):text(module:get_option_string("push_notification_important_body", "New Message!")));
		end
		event.important = true;
		return;
	end
	local stanza = event.original_stanza;
	if not stanza then return; end
	if announcement(stanza) or call_child(stanza, "participants") then
		event.reason = "call";
		return true;
	end
end, 10);

-- After mod_mam has stored them, and before anything picks a single resource
module:hook("message/bare", function (event)
	local stanza = event.stanza;
	if not announcement(stanza) then return; end
	local username = jid_split(stanza.attr.to or stanza.attr.from);
	if not user_exists(username, host) then return; end
	local user = bare_sessions[username.."@"..host];
	for _, session in pairs(user and user.sessions or {}) do
		if session.full_jid then session.send(stanza); end
	end
	push(username, stanza);
	return true;
end, -0.3);

-- mod_csi_simple would hold these back while a phone's screen is off
module:hook("csi-is-stanza-important", function (event)
	if st.is_stanza(event.stanza) and call_child(event.stanza) then
		event.reason = "call";
		return true;
	end
end);
