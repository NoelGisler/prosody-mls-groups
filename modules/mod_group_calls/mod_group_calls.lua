-- Group Calls (urn:xmpp:group-calls:1), server side
--
--   Component "groups.example.org" "group_service"
--     modules_enabled = { "group_calls" }
--
-- Keeps track of who is in the call of a channel and hands out access to a LiveKit
-- server, which forwards the media. The media are encrypted by the clients with
-- keys from the channel's MLS group, so neither Prosody nor LiveKit can read them.

local st = require "util.stanza";
local throttle = require "util.throttle";
local cache = require "util.cache";
local datetime = require "util.datetime";
local json = require "util.json";
local jwt = require "util.jwt";
local http = require "net.http";
local random_bytes = require "util.random".bytes;
local to_hex = require "util.hex".encode or require "util.hex".to;
local new_id = require "util.id".medium;
local now = os.time;

local xmlns_calls = "urn:xmpp:group-calls:1";
local xmlns_hints = "urn:xmpp:hints";

local get_space = module:depends "group_service".get_space_by_localpart;
local ds = module:require "mod_mls/mls_ds";
local mkerr, send_error = ds.error, ds.send_error;

local client_url = module:get_option_string("group_calls_livekit_url"); -- for clients: wss://livekit.example.org
local api_url = module:get_option_string("group_calls_livekit_api_url"); -- for us: http://livekit:7880
local api_key = module:get_option_string("group_calls_livekit_key");
local api_secret = module:get_option_string("group_calls_livekit_secret");
local max_participants = module:get_option_number("group_calls_max_participants", 50);
local lease = module:get_option_number("group_calls_lease", 60);
local starts_per_hour = module:get_option_number("group_calls_starts_per_hour", 20);
local token_lifetime = 300; -- only for connecting, LiveKit renews the tokens of those who are connected

if not (client_url and api_key and api_secret) then
	error("mod_group_calls needs group_calls_livekit_url, group_calls_livekit_key and group_calls_livekit_secret");
elseif not client_url:match("^wss?://") then
	error("group_calls_livekit_url has to begin with wss://");
elseif #api_secret < 32 then
	error("group_calls_livekit_secret has to have at least 32 characters");
end
if client_url:match("^ws://") then
	module:log("warn", "group_calls_livekit_url is not encrypted (ws://), use this for tests only");
end
api_url = (api_url or client_url:gsub("^ws", "http")):gsub("/+$", "");

module:add_feature(xmlns_calls);
module:hook("space-disco-info", function (event)
	event.reply:tag("feature", { var = xmlns_calls }):up();
end);

-- Calls are kept by the key of their channel, "localpart/id"
local function get_channel(key)
	local localpart, id = key:match("^(.*)/([^/]*)$");
	local space = localpart and get_space(localpart);
	return space and space:channel(id);
end

local function int(n) return ("%d"):format(n); end
local function not_found() return mkerr("cancel", "item-not-found"); end
local function bad_request(text) return mkerr("modify", "bad-request", nil, nil, text); end

-- LiveKit ---------------------------------------------------------------------------

local function sign(claims, lifetime)
	claims.iss, claims.nbf, claims.exp = api_key, now(), now() + lifetime;
	return jwt.sign(api_secret, claims);
end

local function permission(channel, jid)
	local may_send = channel:may_send(jid);
	return { canPublish = may_send, canSubscribe = true, canPublishData = false, canUpdateOwnMetadata = false }, may_send;
end

local function participant_token(channel, call, session, jid)
	local video = permission(channel, jid);
	video.roomJoin, video.room = true, call.id;
	return sign({ sub = session, video = video }, token_lifetime);
end

-- Calls a method of LiveKit's RoomService, and repeats it for a while if that fails
local retry_after = { 2, 10, 30, 60 };
local function livekit(method, grant, body, attempt)
	attempt = attempt or 1;
	http.request(api_url.."/twirp/livekit.RoomService/"..method, {
		method = "POST";
		headers = { ["Content-Type"] = "application/json", ["Authorization"] = "Bearer "..sign({ video = grant }, 60) };
		body = json.encode(body);
	}, function (response, code)
		if code == 200 or code == 404 then return; end -- 404: not there any more
		local delay = retry_after[attempt];
		module:log(delay and "warn" or "error", "LiveKit did not carry out %s: %s %s", method, code, tostring(response):sub(1, 200));
		if delay then
			module:add_timer(delay, function ()
				if body.revoke_token_ts then body.revoke_token_ts = now() + 1; end
				livekit(method, grant, body, attempt + 1);
			end);
		end
	end);
end

local function disconnect(call, session)
	-- With token_revocation enabled in LiveKit, the time also makes the session's tokens invalid
	livekit("RemoveParticipant", { roomAdmin = true, room = call.id },
		{ room = call.id, identity = session, revoke_token_ts = now() + 1 });
end

-- State -------------------------------------------------------------------------------

-- [key of the channel] = { id, started, actor, media, used = { [session] = true },
--   participants = { [session] = { jid, device, since, expires, may_send } } }
local calls = {};
local store = module:open_store("space_calls");

local function save(key)
	local ok, err = store:set(key, calls[key]);
	if not ok then module:log("error", "Could not store the call of %s: %s", key, err); end
end

local function participant_element(session, p)
	return st.stanza("participant", {
		xmlns = xmlns_calls, session = session, jid = p.jid, device = p.device, since = datetime.datetime(p.since);
	});
end

local function call_element(call)
	local el = st.stanza("call", {
		xmlns = xmlns_calls, id = call.id, started = datetime.datetime(call.started), actor = call.actor, media = call.media;
	});
	local list = {};
	for session, p in pairs(call.participants) do list[#list+1] = { session, p }; end
	table.sort(list, function (a, b)
		if a[2].since ~= b[2].since then return a[2].since < b[2].since; end
		return a[1] < b[1];
	end);
	for _, item in ipairs(list) do el:add_child(participant_element(item[1], item[2])); end
	return el;
end

-- Tells the audience who has come and gone. The first change goes out at once, those
-- that follow within a second together.
local news = {}; -- [key] = { call = id, order = { session... }, elements = { [session] = element } }

local function send_news(key)
	local channel, batch = get_channel(key), news[key];
	if not batch or #batch.order == 0 or not channel then
		news[key] = nil;
		return;
	end
	news[key] = { call = batch.call, order = {}, elements = {} };
	local el = st.stanza("participants", { xmlns = xmlns_calls, call = batch.call });
	for _, session in ipairs(batch.order) do el:add_child(batch.elements[session]); end
	channel:deliver(channel:message(new_id(), {}):add_child(el):tag("no-store", { xmlns = xmlns_hints }):up());
	module:add_timer(1, function () send_news(key); end);
end

local function tell(key, call, session, element)
	local batch = news[key];
	local waiting = batch ~= nil;
	if batch and batch.call ~= call.id then -- belongs to a call that is over
		batch.call, batch.order, batch.elements = call.id, {}, {};
	elseif not batch then
		batch = { call = call.id, order = {}, elements = {} };
		news[key] = batch;
	end
	if not batch.elements[session] then table.insert(batch.order, session); end
	batch.elements[session] = element;
	if not waiting then send_news(key); end
end

local function finish(channel, key, actor)
	local call = calls[key];
	calls[key] = nil;
	save(key);
	news[key] = nil;
	livekit("DeleteRoom", { roomCreate = true }, { room = call.id });
	if channel then
		channel:post(nil, { actor = actor }, { st.stanza("ended", {
			xmlns = xmlns_calls, call = call.id, duration = int(math.max(0, now() - call.started));
		}) });
	end
end

local function drop(channel, key, sessions)
	local call = calls[key];
	for _, session in ipairs(sessions) do
		local p = call.participants[session];
		call.participants[session] = nil;
		disconnect(call, session);
		tell(key, call, session, st.stanza("left", { xmlns = xmlns_calls, session = session, jid = p.jid }));
	end
	if next(call.participants) == nil then
		finish(channel, key, nil);
	elseif #sessions > 0 then
		save(key);
	end
end

-- Devices that are in the MLS group and stay there, or nil if there is no such group
local function mls_devices(channel)
	if not channel.space:encrypted() or not channel.log.mls:exists() then return nil; end
	local handle = channel.log.mls:group();
	if not handle then return nil; end
	local leaving, devices = {}, {};
	for _, p in ipairs(channel.log.mls.data.proposals) do
		if p.leaf then leaving[p.leaf] = true; end
	end
	for _, leaf in ipairs(handle:leaves()) do
		if not leaving[leaf.index] then devices[leaf.account.." "..leaf.device] = true; end
	end
	return devices;
end

-- Whether the MLS group excludes the device of a participant. After a reset, participants are
-- not in the new MLS group at first. They stay, unless their account has removed the device.
local function excluded(channel, devices, p)
	if not devices then return false; end
	local gid = channel.log.mls.data.gid;
	if devices[p.jid.." "..p.device] then
		p.mls = gid;
		return false;
	end
	local known = (channel.log.mls.data.roster or {})[p.jid];
	return p.mls == gid or known ~= nil and not known.devices[p.device];
end

-- Applies a change in the space to the call of one of its channels
local function apply_change(key, call)
	local channel = get_channel(key);
	if not channel then return finish(nil, key, nil); end
	local devices = mls_devices(channel);
	local gone, joined_mls = {}, false;
	for session, p in pairs(call.participants) do
		local mls = p.mls;
		if not channel:has(p.jid) or excluded(channel, devices, p) then
			gone[#gone+1] = session;
		else
			joined_mls = joined_mls or p.mls ~= mls;
			local rights, may_send = permission(channel, p.jid);
			if may_send ~= p.may_send then
				p.may_send = may_send;
				livekit("UpdateParticipant", { roomAdmin = true, room = call.id }, { room = call.id, identity = session, permission = rights });
			end
		end
	end
	if #gone > 0 then
		drop(channel, key, gone);
	elseif joined_mls then
		save(key);
	end
end

module:hook("space-changed", function (event)
	local prefix = event.space.localpart.."/";
	local affected = {};
	for key, call in pairs(calls) do
		if key:sub(1, #prefix) == prefix then affected[key] = call; end
	end
	for key, call in pairs(affected) do
		if calls[key] == call then apply_change(key, call); end
	end
end);

-- Participants that have not been heard from
local function sweep()
	for key, call in pairs(calls) do
		local gone = {};
		for session, p in pairs(call.participants) do
			if p.expires < now() then gone[#gone+1] = session; end
		end
		if #gone > 0 or next(call.participants) == nil then
			module:add_timer(0, function ()
				if calls[key] ~= call then return; end
				for i = #gone, 1, -1 do
					local p = call.participants[gone[i]];
					if not p or p.expires >= now() then table.remove(gone, i); end
				end
				if #gone > 0 or next(call.participants) == nil then drop(get_channel(key), key, gone); end
			end);
		end
	end
	return math.max(1, math.min(10, lease / 4));
end
module:add_timer(1, sweep);

-- After a restart, everybody gets the time of one lease to report back
do
	local list = {};
	for key in store:users() do list[#list+1] = key; end
	for _, key in ipairs(list) do
		local call = store:get(key);
		if call then
			for _, p in pairs(call.participants) do p.expires = now() + lease; end
			calls[key] = call;
		end
	end
end

-- Requests ------------------------------------------------------------------------------

local handlers = {};
local starts = cache.new(1000);

local function parse_id(id) return id and #id == 32 and id:match("^[0-9a-f]+$"); end

local function reply_joined(event, call, session)
	local expires = now() + token_lifetime;
	event.origin.send(st.reply(event.stanza)
		:tag("joined", { xmlns = xmlns_calls, session = session, lease = int(lease) })
			:add_child(call_element(call))
			:tag("livekit", {
				url = client_url, token = participant_token(event.channel, call, session, event.from), expires = datetime.datetime(expires);
			}));
end

handlers["set:join"] = function (event)
	local channel, el, from = event.channel, event.element, event.from;
	local key = channel.key;
	local call = calls[key];
	local session, device = parse_id(el.attr.session), parse_id(el.attr.device);
	if not session or not device then return nil, bad_request("Missing or invalid 'session' or 'device'"); end
	local media = el.attr.media or "audio";
	if media ~= "audio" and media ~= "video" then return nil, bad_request("Invalid 'media'"); end
	if el.attr.call and not (call and call.id == el.attr.call) then return nil, not_found(); end

	local present = call and call.participants[session];
	if present then -- whatever the state of the MLS group is
		if present.jid ~= from or present.device ~= device then return nil, mkerr("cancel", "conflict"); end
		-- Not stored, a restart renews all of them anyway
		present.expires = now() + lease;
		return reply_joined(event, call, session);
	elseif call and call.used[session] then
		-- It would get the same key as before
		return nil, mkerr("cancel", "conflict", nil, nil, "The session has ended, choose a new one");
	end

	if channel.space:encrypted() then
		if not channel.log.mls:exists() then return nil, not_found(); end
		local devices = mls_devices(channel);
		if not devices or not devices[from.." "..device] then return nil, mkerr("auth", "forbidden", "not-in-mls-group", { xmlns = xmlns_calls }); end
	end

	local started;
	if not call then
		if not channel:may_send(from) then return nil, mkerr("auth", "forbidden"); end
		local limit = starts:get(from);
		if not limit then
			limit = throttle.create(starts_per_hour, 3600);
			starts:set(from, limit);
		end
		if not limit:poll(1) then return nil, mkerr("wait", "resource-constraint", nil, nil, "Too many calls"); end
		call = { id = to_hex(random_bytes(16)), started = now(), actor = from, media = media, used = {}, participants = {} };
		local ring = (el.attr.ring == "true" or el.attr.ring == "1") and "true" or nil;
		started = channel:append(nil, { actor = from }, { st.stanza("started", {
			xmlns = xmlns_calls, call = call.id, media = media, ring = ring;
		}) });
		calls[key] = call;
	else
		local n = 0;
		for _ in pairs(call.participants) do n = n + 1; end
		if n >= max_participants then return nil, mkerr("wait", "resource-constraint", nil, nil, "The call is full"); end
	end
	local _, may_send = permission(channel, from);
	local p = { jid = from, device = device, since = now(), expires = now() + lease, may_send = may_send, mls = channel.space:encrypted() and channel.log.mls.data.gid or nil };
	call.participants[session], call.used[session] = p, true;
	save(key);
	reply_joined(event, call, session);
	if started then channel:deliver(started); end
	tell(key, call, session, participant_element(session, p));
end

local function current_call(event)
	local call = calls[event.channel.key];
	return call and call.id == event.element.attr.call and call or nil;
end

handlers["set:leave"] = function (event)
	local call = current_call(event);
	local session = event.element.attr.session;
	local p = call and session and call.participants[session];
	if not p or p.jid ~= event.from then return nil, not_found(); end
	event.origin.send(st.reply(event.stanza));
	drop(event.channel, event.channel.key, { session });
end

handlers["set:decline"] = function (event)
	local call = current_call(event);
	if not call then return nil, not_found(); end
	event.origin.send(st.reply(event.stanza));
	-- Only for the user's other devices, so that they stop ringing
	local channel = event.channel;
	channel:deliver(channel:message(new_id(), {}):tag("declined", { xmlns = xmlns_calls, call = call.id }):up()
		:tag("no-store", { xmlns = xmlns_hints }):up(), { event.from });
end

handlers["set:end"] = function (event)
	if not event.channel.space:may(event.from, "admin") then return nil, mkerr("auth", "forbidden"); end
	if not current_call(event) then return nil, not_found(); end
	event.origin.send(st.reply(event.stanza));
	finish(event.channel, event.channel.key, event.from);
end

handlers["get:call"] = function (event)
	local call = calls[event.channel.key];
	event.origin.send(st.reply(event.stanza):add_child(call and call_element(call) or st.stanza("call", { xmlns = xmlns_calls })));
end

-- mod_group_service has checked that the sender is in the audience
module:hook("channel-iq/"..xmlns_calls, function (event)
	local handler = handlers[event.stanza.attr.type..":"..event.element.name];
	if not handler then return; end
	local _, err = handler(event);
	if err then send_error(event.origin, event.stanza, err); end
	return true;
end);
