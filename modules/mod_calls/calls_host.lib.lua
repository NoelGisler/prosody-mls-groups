-- What the host of a call does in one-on-one calls and in group calls (urn:xmpp:calls:0,
-- sections 5 and 8.1): sessions, leases, and access to a LiveKit server.
-- Used by mod_calls for accounts, and by mod_group_calls for channels.
-- luacheck: globals module

local st = require "util.stanza";
local throttle = require "util.throttle";
local cache = require "util.cache";
local datetime = require "util.datetime";
local json = require "util.json";
local jwt = require "util.jwt";
local http = require "net.http";
local random_bytes = require "util.random".bytes;
local to_hex = require "util.hex".encode or require "util.hex".to;
local now = os.time;

local xmlns_calls = "urn:xmpp:calls:0";
local token_lifetime = 300; -- only for connecting, LiveKit renews the tokens of those who are connected

local lib = { xmlns = xmlns_calls };

function lib.int(n) return ("%d"):format(n); end
local int = lib.int;

function lib.is_id(id) return id ~= nil and #id == 32 and id:match("^[0-9a-f]+$") ~= nil; end
local is_id = lib.is_id;

function lib.bool(value) return value == "true" or value == "1"; end

-- In the form that send_error of mod_mls/mls_ds takes
local function mkerr(err_type, condition, app, text)
	return { type = err_type, condition = condition, app = app, attr = app and { xmlns = xmlns_calls }, text = text };
end
lib.error = mkerr;
function lib.not_found() return mkerr("cancel", "item-not-found"); end
function lib.bad_request(text) return mkerr("modify", "bad-request", nil, text); end
function lib.not_in_mls_group() return mkerr("auth", "forbidden", "not-in-mls-group"); end

-- Returns a function that says whether an account may start another call
function lib.limiter(per_hour)
	local limits = cache.new(10000);
	return function (account)
		local limit = limits:get(account);
		if not limit then
			limit = throttle.create(per_hour, 3600);
			limits:set(account, limit);
		end
		return limit:poll(1);
	end;
end

-- LiveKit ---------------------------------------------------------------------------

local client_url, api_url, api_key, api_secret;

-- Reads the options "calls_livekit_...", or those with another prefix that take precedence.
-- Returns whether there is a LiveKit server.
function lib.configure(prefix)
	local function option(name)
		return prefix and module:get_option_string(prefix..name) or module:get_option_string("calls_livekit_"..name);
	end
	client_url = option("url"); -- for clients: wss://livekit.example.org
	api_url = option("api_url"); -- for us: http://livekit:7880
	api_key, api_secret = option("key"), option("secret");
	if not (client_url or api_url or api_key or api_secret) then return false; end
	if not (client_url and api_key and api_secret) then
		error("Calls need calls_livekit_url, calls_livekit_key and calls_livekit_secret");
	elseif not client_url:match("^wss?://") then
		error("calls_livekit_url has to begin with wss://");
	elseif #api_secret < 32 then
		error("calls_livekit_secret has to have at least 32 characters");
	end
	if client_url:match("^ws://") then
		module:log("warn", "calls_livekit_url is not encrypted (ws://), use this for tests only");
	end
	api_url = (api_url or client_url:gsub("^ws", "http")):gsub("/+$", "");
	return true;
end

local function sign(claims, lifetime)
	claims.iss, claims.nbf, claims.exp = api_key, now(), now() + lifetime;
	return jwt.sign(api_secret, claims);
end

local function permission(can_publish)
	return { canPublish = can_publish, canSubscribe = true, canPublishData = false, canUpdateOwnMetadata = false };
end

local function livekit_element(call, session)
	local video = permission(call.participants[session].may_send);
	video.roomJoin, video.room = true, call.id;
	return st.stanza("livekit", {
		xmlns = xmlns_calls, url = client_url, expires = datetime.datetime(now() + token_lifetime);
		token = sign({ sub = session, video = video }, token_lifetime);
	});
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

-- MLS -----------------------------------------------------------------------------------

-- Devices that are in an MLS group and stay there, or nil if there is no such group
function lib.mls_devices(conv)
	local handle = conv and conv:exists() and conv:group();
	if not handle then return nil; end
	local leaving, devices = {}, {};
	for _, p in ipairs(conv.data.proposals) do
		if p.leaf then leaving[p.leaf] = true; end
	end
	for _, leaf in ipairs(handle:leaves()) do
		if not leaving[leaf.index] then devices[leaf.account.." "..leaf.device] = true; end
	end
	return devices;
end

-- Whether a device may join a call, as far as the MLS group is concerned. Returns an error if not.
function lib.check_device(conv, account, device)
	if not conv:exists() then return lib.not_found(); end
	local devices = lib.mls_devices(conv);
	if not devices or not devices[account.." "..device] then return lib.not_in_mls_group(); end
end

-- Whether the MLS group excludes the device of a participant. After a reset, participants are
-- not in the new MLS group at first. They stay, unless their account has removed the device.
-- 'devices' is the result of mls_devices.
function lib.excluded(conv, devices, p)
	if not devices then return false; end
	local gid = conv.data.gid;
	if devices[p.jid.." "..p.device] then
		p.mls = gid;
		return false;
	end
	local known = (conv.data.roster or {})[p.jid];
	return p.mls == gid or known ~= nil and not known.devices[p.device];
end

-- Calls -----------------------------------------------------------------------------------

local function participant_element(session, p)
	return st.stanza("participant", {
		xmlns = xmlns_calls, session = session, jid = p.jid, device = p.device, address = p.address, since = datetime.datetime(p.since);
	});
end

function lib.call_element(call, with)
	if not call then return st.stanza("call", { xmlns = xmlns_calls, with = with }); end
	local el = st.stanza("call", {
		xmlns = xmlns_calls, with = with, id = call.id, started = datetime.datetime(call.started), actor = call.actor, media = call.media;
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

local book = {};
local book_mt = { __index = book };

-- opts:
--   store      name of the store
--   lease      seconds after which a participant that isn't heard from is dropped
--   collect    whether to collect the news about participants that follow within a second
--   send(key, call, build)     sends the element that build(with) returns to all, not to be archived
--   finished(key, call, how)   announces the end. 'how' is what was given to drop() or finish().
--   is_over(call)              whether the call ends with the participants who are left
--   loaded(key, call)          optional: after a restart
--
-- calls: { [key] = { id, started, actor, media, used = { [session] = true },
--   participants = { [session] = { jid, device, address, since, expires, may_send, mls } } } }
-- The callbacks can keep more in it.
function lib.new(opts)
	local self = setmetatable(opts, book_mt);
	self.calls, self.news = {}, {};
	self.storage = module:open_store(self.store);

	-- After a restart, everybody gets the time of one lease to report back
	local list = {};
	for key in self.storage:users() do list[#list+1] = key; end
	for _, key in ipairs(list) do
		local call = self.storage:get(key);
		if call then
			for _, p in pairs(call.participants) do p.expires = now() + self.lease; end
			self.calls[key] = call;
			if self.loaded then self.loaded(key, call); end
		end
	end
	module:add_timer(1, function ()
		self:sweep();
		return math.max(1, math.min(10, self.lease / 4));
	end);
	return self;
end

function book:save(key)
	local ok, err = self.storage:set(key, self.calls[key]);
	if not ok then module:log("error", "Could not store the call of %s: %s", key, err); end
end

-- News of participants: { { session, element } ... }

local function send_changes(self, key, call, changes)
	self.send(key, call, function (with)
		local el = st.stanza("participants", { xmlns = xmlns_calls, with = with, call = call.id });
		for _, change in ipairs(changes) do el:add_child(st.clone(change[2])); end
		return el;
	end);
end

-- news: { [key] = { call, order = { session... }, elements = { [session] = element } } }
local function send_news(self, key)
	local batch = self.news[key];
	if not batch or #batch.order == 0 then
		self.news[key] = nil;
		return;
	end
	self.news[key] = { call = batch.call, order = {}, elements = {} };
	local changes = {};
	for i, session in ipairs(batch.order) do changes[i] = { session, batch.elements[session] }; end
	module:add_timer(1, function () send_news(self, key); end);
	send_changes(self, key, batch.call, changes);
end

function book:tell(key, call, changes)
	if not self.collect then return send_changes(self, key, call, changes); end
	-- The first ones go out at once, those that follow within a second together
	local batch = self.news[key];
	local waiting = batch ~= nil;
	if not batch or batch.call ~= call then -- none, or of a call that is over
		batch = { call = call, order = {}, elements = {} };
		self.news[key] = batch;
	end
	for _, change in ipairs(changes) do
		if not batch.elements[change[1]] then table.insert(batch.order, change[1]); end
		batch.elements[change[1]] = change[2];
	end
	if not waiting then send_news(self, key); end
end

function book:finish(key, how)
	local call = self.calls[key];
	self.calls[key], self.news[key] = nil, nil;
	self:save(key);
	livekit("DeleteRoom", { roomCreate = true }, { room = call.id });
	self.finished(key, call, how or {});
end

local function take_out(call, session, changes)
	local p = call.participants[session];
	call.participants[session] = nil;
	disconnect(call, session);
	changes[#changes+1] = { session, st.stanza("left", { xmlns = xmlns_calls, session = session, jid = p.jid }) };
end

-- Removes participants, and ends the call if it is over then
function book:drop(key, sessions, how)
	local call, changes = self.calls[key], {};
	for _, session in ipairs(sessions) do take_out(call, session, changes); end
	local over = self.is_over(call);
	-- Without collecting, the end says it all
	if #changes > 0 and (self.collect or not over) then self:tell(key, call, changes); end
	if over then
		self:finish(key, how);
	elseif #changes > 0 then
		self:save(key);
	end
end

-- Removes the participants for which test(p) holds
function book:drop_where(key, test, how)
	local gone = {};
	for session, p in pairs(self.calls[key].participants) do
		if test(p) then gone[#gone+1] = session; end
	end
	if #gone > 0 then self:drop(key, gone, how); end
	return #gone > 0;
end

function book:set_may_send(call, session, may_send) -- luacheck: ignore 212/self
	local p = call.participants[session];
	if p.may_send == may_send then return; end
	p.may_send = may_send;
	livekit("UpdateParticipant", { roomAdmin = true, room = call.id }, { room = call.id, identity = session, permission = permission(may_send) });
end

-- Participants that have not been heard from
function book:sweep()
	local function expired(p) return p.expires < now(); end
	for key, call in pairs(self.calls) do
		local any = self.is_over(call);
		for _, p in pairs(call.participants) do any = any or expired(p); end
		if any then
			module:add_timer(0, function ()
				if self.calls[key] ~= call then return; end
				if not self:drop_where(key, expired, { lost = true }) and self.is_over(call) then self:finish(key, { lost = true }); end
			end);
		end
	end
end

-- The call that a request names, or nil
function book:named(key, el)
	local call = self.calls[key];
	return call and call.id == el.attr.call and call or nil;
end

-- Handles <join/>. Returns an error, or nothing. 'r' describes the request:
--   origin, stanza, element, key, with
--   from             bare JID
--   address          full JID, if participants are to learn it
--   may_send         whether the account can send media
--   check(device)    returns an error if the device can't join
--   may_start()      returns an error if the account can't start a call
--   started(call)    prepares the announcement and returns a function that sends it
--   joined(call)     optional: before the call is stored
--   max              optional: highest number of participants
--   extra            optional: another element for the reply
--   mls              ID of the MLS group, if it was checked
function book:join(r)
	local el, key, from = r.element, r.key, r.from;
	local call = self.calls[key];
	local session, device = el.attr.session, el.attr.device;
	if not is_id(session) or not is_id(device) then return lib.bad_request("Missing or invalid 'session' or 'device'"); end
	local media = el.attr.media or "audio";
	if media ~= "audio" and media ~= "video" then return lib.bad_request("Invalid 'media'"); end
	if el.attr.call and not (call and call.id == el.attr.call) then return lib.not_found(); end

	local function reply()
		local joined = st.stanza("joined", { xmlns = xmlns_calls, with = r.with, session = session, lease = int(self.lease) })
			:add_child(lib.call_element(call))
			:add_child(livekit_element(call, session));
		if r.extra then joined:add_child(r.extra); end
		r.origin.send(st.reply(r.stanza):add_child(joined));
	end

	local present = call and call.participants[session];
	if present then -- whatever the state of the MLS group is
		if present.jid ~= from or present.device ~= device then return mkerr("cancel", "conflict"); end
		-- Not stored, a restart renews all of them anyway
		present.expires = now() + self.lease;
		local moved = present.address ~= r.address;
		if moved then
			present.address = r.address;
			self:save(key);
		end
		reply();
		if moved then self:tell(key, call, { { session, participant_element(session, present) } }); end
		return;
	end

	-- An account is in a call with one device
	local replaced, n, elsewhere = {}, 0, false;
	for other, p in pairs(call and call.participants or {}) do
		n = n + 1;
		if p.jid == from then
			replaced[#replaced+1] = other;
			elsewhere = elsewhere or p.device ~= device;
		end
	end
	elsewhere = elsewhere and not lib.bool(el.attr.move) and mkerr("cancel", "conflict", "joined-elsewhere");
	if call and call.used[session] then
		-- It would get the same key as before
		return elsewhere or mkerr("cancel", "conflict", nil, "The session has ended, choose a new one");
	end
	local err = r.check(device) or elsewhere;
	if err then return err; end

	local announce;
	if not call then
		err = r.may_start();
		if err then return err; end
		call = { id = to_hex(random_bytes(16)), started = now(), actor = from, media = media, used = {}, participants = {} };
		announce = r.started(call);
		self.calls[key] = call;
	elseif r.max and n - #replaced >= r.max then
		return mkerr("wait", "resource-constraint", nil, "The call is full");
	end
	local p = { jid = from, device = device, address = r.address, since = now(), expires = now() + self.lease, may_send = r.may_send, mls = r.mls };
	local changes = { { session, participant_element(session, p) } };
	for _, other in ipairs(replaced) do take_out(call, other, changes); end
	call.participants[session], call.used[session] = p, true;
	if r.joined then r.joined(call); end
	self:save(key);
	reply();
	if announce then announce(); end
	self:tell(key, call, changes);
end

-- Handles <leave/>. Any device of the account can end its session.
function book:leave(r)
	local call = self:named(r.key, r.element);
	local session = r.element.attr.session;
	local p = call and session and call.participants[session];
	if not p or p.jid ~= r.from then return lib.not_found(); end
	r.origin.send(st.reply(r.stanza));
	self:drop(r.key, { session });
end

return lib;
