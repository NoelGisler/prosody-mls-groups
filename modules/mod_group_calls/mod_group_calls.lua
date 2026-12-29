-- Group Calls (urn:xmpp:group-calls:2), server side
--
--   Component "groups.example.org" "group_service"
--     modules_enabled = { "group_calls" }
--
-- Calls in the channels of a space. What they have in common with one-on-one calls, such as
-- sessions and the access to LiveKit, is in mod_calls/calls_host.lib.lua. The media are
-- encrypted by the clients with keys from the channel's MLS group, so neither Prosody nor
-- LiveKit can read them.

local st = require "util.stanza";
local new_id = require "util.id".medium;
local now = os.time;

local xmlns_group_calls = "urn:xmpp:group-calls:2";
local xmlns_hints = "urn:xmpp:hints";

local get_space = module:depends "group_service".get_space_by_localpart;
local send_error = module:require "mod_mls/mls_ds".send_error;
local lib = module:require "mod_calls/calls_host";
local xmlns_calls, mkerr = lib.xmlns, lib.error;

local max_participants = module:get_option_number("group_calls_max_participants", 50);
local may_start = lib.limiter(module:get_option_number("group_calls_starts_per_hour", 20));

if not lib.configure("group_calls_livekit_") then
	error("mod_group_calls needs calls_livekit_url, calls_livekit_key and calls_livekit_secret");
end

module:add_feature(xmlns_group_calls);
module:hook("space-disco-info", function (event)
	event.reply:tag("feature", { var = xmlns_group_calls }):up();
end);

-- Calls are kept by the key of their channel, "localpart/id"
local function get_channel(key)
	local localpart, id = key:match("^(.*)/([^/]*)$");
	local space = localpart and get_space(localpart);
	return space and space:channel(id);
end

local calls = lib.new {
	store = "space_calls";
	lease = module:get_option_number("group_calls_lease", 60);
	collect = true;
	send = function (key, _, build)
		local channel = get_channel(key);
		if channel then channel:deliver(channel:message(new_id(), {}):add_child(build()):tag("no-store", { xmlns = xmlns_hints }):up()); end
	end;
	is_over = function (call) return next(call.participants) == nil; end;
	finished = function (key, call, how)
		local channel = get_channel(key);
		if channel then
			channel:post(nil, { actor = how.actor }, { st.stanza("ended", {
				xmlns = xmlns_calls, call = call.id, duration = lib.int(math.max(0, now() - call.started));
			}) });
		end
	end;
};

-- Applies a change in the space to the call of one of its channels
local function apply_change(key, call)
	local channel = get_channel(key);
	if not channel then return calls:finish(key); end
	local devices = channel.space:encrypted() and lib.mls_devices(channel.log.mls);
	local gone, joined_mls = {}, false;
	for session, p in pairs(call.participants) do
		local mls = p.mls;
		if not channel:has(p.jid) or lib.excluded(channel.log.mls, devices, p) then
			gone[#gone+1] = session;
		else
			joined_mls = joined_mls or p.mls ~= mls;
			calls:set_may_send(call, session, channel:may_send(p.jid));
		end
	end
	if #gone > 0 then
		calls:drop(key, gone);
	elseif joined_mls then
		calls:save(key);
	end
end

module:hook("space-changed", function (event)
	local prefix = event.space.localpart.."/";
	local affected = {};
	for key, call in pairs(calls.calls) do
		if key:sub(1, #prefix) == prefix then affected[key] = call; end
	end
	for key, call in pairs(affected) do
		if calls.calls[key] == call then apply_change(key, call); end
	end
end);

-- Requests ------------------------------------------------------------------------------

local handlers = {};

handlers["set:join"] = function (r)
	local channel, from = r.channel, r.from;
	local encrypted = channel.space:encrypted();
	r.max, r.may_send, r.mls = max_participants, channel:may_send(from), encrypted and channel.log.mls.data.gid or nil;
	function r.check(device)
		return encrypted and lib.check_device(channel.log.mls, from, device) or nil;
	end
	function r.may_start()
		if not r.may_send then return mkerr("auth", "forbidden"); end
		if not may_start(from) then return mkerr("wait", "resource-constraint", nil, "Too many calls"); end
	end
	function r.started(call)
		local message = channel:append(nil, { actor = from }, { st.stanza("started", {
			xmlns = xmlns_calls, call = call.id, media = call.media, ring = lib.bool(r.element.attr.ring) and "true" or nil;
		}) });
		return function () channel:deliver(message); end;
	end
	return calls:join(r);
end

handlers["set:leave"] = function (r) return calls:leave(r); end

handlers["set:decline"] = function (r)
	local call, channel = calls:named(r.key, r.element), r.channel;
	if not call then return lib.not_found(); end
	r.origin.send(st.reply(r.stanza));
	-- Only for the user's other devices, so that they stop ringing
	channel:deliver(channel:message(new_id(), {}):tag("declined", { xmlns = xmlns_group_calls, call = call.id }):up()
		:tag("no-store", { xmlns = xmlns_hints }):up(), { r.from });
end

handlers["get:call"] = function (r)
	r.origin.send(st.reply(r.stanza):add_child(lib.call_element(calls.calls[r.key])));
end

local function handle_end(r)
	if not r.channel.space:may(r.from, "admin") then return mkerr("auth", "forbidden"); end
	if not calls:named(r.key, r.element) then return lib.not_found(); end
	r.origin.send(st.reply(r.stanza));
	calls:finish(r.key, { actor = r.from });
end

-- mod_group_service has checked that the sender is in the audience
local function hook_requests(xmlns, list)
	module:hook("channel-iq/"..xmlns, function (event)
		local handler = list[event.stanza.attr.type..":"..event.element.name];
		if not handler then return; end
		local err = handler {
			origin = event.origin, stanza = event.stanza, element = event.element;
			channel = event.channel, key = event.channel.key, from = event.from;
		};
		if err then send_error(event.origin, event.stanza, err); end
		return true;
	end);
end
hook_requests(xmlns_calls, handlers);
hook_requests(xmlns_group_calls, { ["set:end"] = handle_end });
