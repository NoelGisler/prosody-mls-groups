-- Account-Based Group Chat (urn:xmpp:groups:1), group service
--
--   Component "groups.example.org" "group_service"
--
-- Hosts the spaces: members, roles, policy and channels, the logs, and the
-- Delivery Services for their MLS groups.
--
-- A plain group chat is a space with one open channel. Everything that the same
-- accounts can read has one log, one series of numbers and one MLS group: the
-- space with all its open channels, and each private channel by itself.

local st = require "util.stanza";
local jid_bare = require "util.jid".bare;
local jid_split = require "util.jid".split;
local jid_prep = require "util.jid".prep;
local jid_resource = require "util.jid".resource;
local promise = require "util.promise";
local throttle = require "util.throttle";
local cache = require "util.cache";
local datetime = require "util.datetime";
local dataform = require "util.dataforms".new;
local rsm = require "util.rsm";
local base64 = require "util.encodings".base64;
local random_bytes = require "util.random".bytes;
local utf8_length = require "util.encodings".utf8.length;
local new_id = require "util.id".medium;
local now = os.time;

if module:get_host_type() ~= "component" then
	error("mod_group_service is a component: Component \"groups.example.org\" \"group_service\"");
end

local host = module.host;
local xmlns_groups = "urn:xmpp:groups:1";
local xmlns_mam = "urn:xmpp:mam:2";
local xmlns_hints = "urn:xmpp:hints";
local xmlns_sid = "urn:xmpp:sid:0";
local xmlns_retract = "urn:xmpp:message-retract:1";
local xmlns_moderate = "urn:xmpp:message-moderate:1";
local xmlns_disco_info = "http://jabber.org/protocol/disco#info";

local ds = module:require "mod_mls/mls_ds";
local mkerr, send_error, xmlns_mls = ds.error, ds.send_error, ds.xmlns;

module:depends("disco");
ds.serve_blobs("/mls-groups");
module:add_identity("conference", "group", module:get_option_string("name", "Groups"));
module:add_feature(xmlns_groups);
module:add_feature(xmlns_mls);

local max_members = module:get_option_number("group_service_max_members", 1000);
local max_channels = module:get_option_number("group_service_max_channels", 200);
local restrict_creation = module:get_option("group_service_restrict_creation", "local"); -- "local", true (admins) or false
local invites_per_hour = module:get_option_number("group_service_invites_per_hour", 100);
local messages_per_minute = module:get_option_number("group_service_messages_per_minute", 120);
local invite_lifetime = module:get_option_number("group_service_invite_days", 14) * 86400;
local offer_wait = module:get_option_number("group_service_offer_wait", 10);
local position_interval = module:get_option_number("group_service_position_interval", 3);
-- Entries are kept until all members' servers have them, at least and at most this long
local log_min_age = module:get_option_number("group_service_log_min_hours", 24) * 3600;
local log_max_age = module:get_option_number("group_service_log_days", 30) * 86400;
local xmlns_receipts = "urn:xmpp:server-receipts:0";
local max_unreachable = 30 * 86400;
local gone_after = 86400;
local max_page = 100;

-- The stores for each log are kept by its key: "localpart" or "localpart/channel"
local states = module:open_store("spaces");
local mls_store = module:open_store("space_mls"); -- by log
local log_store = module:open_store("space_log", "archive"); -- by log
local position_store = module:open_store("space_positions"); -- by log: { [jid] = { seq, missing = { { first, last } } } }
local stored_store = module:open_store("space_stored"); -- by log: { [jid] = seq }
local open_spaces = module:open_store("space_index"); -- "open" -> { [localpart] = true }
local picture_store = module:open_store("space_pictures"); -- by space: { id, data }

local rank = { member = 1, admin = 2, owner = 3 };
local threshold = { member = true, admin = true };
local default_policy = {
	["edit-info"] = "member", add = "member", ["create-channels"] = "admin", join = "invite", approval = "false";
	encryption = "mls", ["read-positions"] = "true";
};
local policy_order = { "type", "edit-info", "add", "create-channels", "join", "approval", "encryption", "read-positions" };
local policy_values = {
	["edit-info"] = threshold, add = threshold, ["create-channels"] = threshold;
	join = { invite = true, link = true, open = true }, encryption = { mls = true, none = true };
};
local default_channel = { send = "member", admit = "admin", expire = "0" };
-- What versions up to 0.0.24 stored in readable form, until a client has sent it encrypted
local readable_attributes = { "name", "topic", "category", "position" };
-- Base64 of nonce, ciphertext and tag: the longest text is 16,384 bytes, a picture 32,768
local max_details, max_picture = 21884, 43728;

local function get_child(el, name)
	for _, child in ipairs(el.tags) do
		if child.name == name and (child.attr.xmlns == nil or child.attr.xmlns == xmlns_groups) then return child; end
	end
end

local function int(n) return ("%d"):format(n); end
local function token() return (base64.encode(random_bytes(18)):gsub("[+/]", { ["+"] = "-", ["/"] = "_" })); end

local function sorted_keys(t)
	local list = {};
	for key in pairs(t) do list[#list+1] = key; end
	table.sort(list);
	return list;
end

local function copy_table(t)
	local new = {};
	for k, v in pairs(t) do new[k] = type(v) == "table" and copy_table(v) or v; end
	return new;
end

local function request(from, to, child)
	return ds.send_iq(st.iq({ type = "set", from = from, to = to, id = new_id() }):add_child(child), 60);
end

local function reason(e) return type(e) == "table" and e.condition or tostring(e); end

-- Logs ----------------------------------------------------------------------------
--
-- One for each audience, together with its MLS group.
--   space, channel (ID of the private channel, or nil), key, jid,
--   recent = { ["address actor id"] = { seq, time } } (messages that could be repeated)

local log_methods = {};
local log_mt = { __index = log_methods };

local function new_log(space, channel)
	local log = setmetatable({
		space = space, channel = channel, recent = {};
		key = channel and space.localpart.."/"..channel or space.localpart;
		jid = channel and space.jid.."/"..channel or space.jid;
	}, log_mt);
	log.mls = ds.new {
		key = log.key, jid = log.jid, from = space.jid, kind = "group", data = mls_store:get(log.key);
		accounts = function () return log:accounts(); end;
		addresses = function () return { log.jid }; end;
		announced = channel and function (account)
			return (space.log.mls.data.claimed or {})[account];
		end or nil;
		save_state = function (data)
			if log.deleted then return; end
			local ok, err = mls_store:set(log.key, data);
			if not ok then error("Could not store the MLS group of "..log.jid..": "..tostring(err)); end
		end;
		emit = function (build, accounts, kind, actor)
			if log.deleted then return; end
			if accounts then -- outside of the log, only for those concerned
				local message = log:message(new_id(), {});
				for _, child in ipairs { build() } do message:add_child(child); end
				log:deliver(message:tag("store", { xmlns = xmlns_hints }):up(), accounts);
			else
				log:post(nil, { actor = actor }, { build() });
				space:changed(kind);
			end
		end;
	};
	return log;
end

-- The table with seq, version and expiring_since
function log_methods:state()
	local data = self.space.data;
	if self.channel then return data.channels[self.channel]; end
	return data;
end

-- The audience: [JID] = { since }
function log_methods:audience()
	local state = self:state();
	return state and (self.channel and state.accounts or state.members) or {};
end

function log_methods:accounts() return sorted_keys(self:audience()); end

function log_methods:has(jid) return self:audience()[jid] ~= nil; end

-- 'from' is the address of an open channel, or nil
function log_methods:message(id, attr, from)
	attr.xmlns = xmlns_groups;
	if self.channel and attr.seq then attr.log = "channel"; end
	return st.message({ type = "groupchat", id = id, from = from or self.jid }):tag("entry", attr):up();
end

function log_methods:deliver(message, accounts)
	for _, jid in ipairs(accounts or self:accounts()) do
		local copy = st.clone(message);
		copy.attr.to = jid;
		module:send(copy);
	end
end

function log_methods:with_id(message, id)
	return st.clone(message):tag("stanza-id", { xmlns = xmlns_sid, by = self.jid, id = id }):up();
end

-- Gives something its number. It then has to be stored.
function log_methods:prepare(id, attr, children, change, from)
	local state = self:state();
	local seq, time = state.seq + 1, now();
	state.seq = seq;
	attr.seq, attr.stamp = int(seq), datetime.datetime(time);
	if change then
		attr.version, state.version = int(seq), seq;
	end
	local message = self:message(id or "e"..int(seq), attr, from);
	if change then message.tags[1]:add_child(change); end
	for _, child in ipairs(children or {}) do message:add_child(child); end
	return { log = self, seq = seq, message = message, time = time };
end

-- Stores what has a number and returns the message to deliver
function log_methods:store(item)
	local key, err = log_store:append(self.key, nil, item.message, item.time, int(item.seq));
	if not key and err == "quota-limit" then
		module:log("warn", "The log of %s has reached the limit of the storage, dropping the oldest entries", self.jid);
		log_store:delete(self.key, { truncate = 5000 });
		key, err = log_store:append(self.key, nil, item.message, item.time, int(item.seq));
	end
	if not key then return nil, err; end
	return self:with_id(item.message, key);
end

-- For everything that does not change the state. Returns the message to deliver, and the number.
function log_methods:append(id, attr, children, from)
	local item = self:prepare(id, attr, children, nil, from);
	local message, err = self:store(item);
	if not message then
		self:state().seq = item.seq - 1;
		error("Could not store entry of "..self.jid..": "..tostring(err));
	end
	return message, item.seq;
end

function log_methods:post(id, attr, children, from)
	local message, seq = self:append(id, attr, children, from);
	self:deliver(message);
	return seq;
end

function log_methods:find_entry(seq)
	local iter = log_store:find(self.key, { with = int(seq), limit = 1 });
	if iter then return iter(); end
end

function log_methods:last_stored()
	local last = 0;
	for _, _, _, with in log_store:find(self.key, { limit = 1, reverse = true }) or function () end do last = tonumber(with) or last; end
	return last;
end

-- After loading: the state is not stored for every message, the log knows the last number
function log_methods:recover()
	local state = self:state();
	state.seq = math.max(state.seq, self:last_stored());
	for _, message, when in log_store:find(self.key, { start = now() - 86400 }) or function () end do
		local entry = message:get_child("entry", xmlns_groups);
		if entry and entry.attr.actor and not entry.attr.version then
			self:remember(message.attr.from, entry.attr.actor, message.attr.id, tonumber(entry.attr.seq), when);
		end
	end
end

function log_methods:remember(address, actor, id, seq, time)
	self.recent[address.." "..actor.." "..id] = { seq = seq, time = time };
end

function log_methods:recall(address, actor, id)
	local known = self.recent[address.." "..actor.." "..id];
	return known and known.time > now() - 86400 and known or nil;
end

-- Proposals that a change of the audience leads to, for the same entry
function log_methods:mls_changes()
	if not self.space:encrypted() or not self.mls:exists() then return {}; end
	local new, discarded = self.mls:sync();
	if discarded or #new == 0 then return {}; end
	return { self.mls:proposals_element(new) };
end

-- Leaves an entry without its content, so that no gap appears
local function emptied(log, message)
	local entry = message:get_child("entry", xmlns_groups);
	return log:message(message.attr.id, { seq = entry.attr.seq, deleted = "true" }, message.attr.from);
end

function log_methods:erase(id, message)
	local ok, err = log_store:set(self.key, id, emptied(self, message));
	if not ok then module:log("error", "Could not delete message in %s: %s", self.jid, err); end
	return ok;
end

function log_methods:drop_account(jid)
	for _, store in ipairs { position_store, stored_store } do
		local all = store:get(self.key);
		if all and all[jid] then
			all[jid] = nil;
			store:set(self.key, next(all) and all or nil);
		end
	end
	if self.dirty then self.dirty[jid] = nil; end
end

function log_methods:clear_positions()
	self.dirty = nil;
	position_store:set(self.key, nil);
end

local function position_element(jid, position)
	local el = st.stanza("position", { xmlns = xmlns_receipts, jid = jid, seq = int(position.seq) });
	for _, range in ipairs(position.missing or {}) do el:tag("missing", { first = int(range[1]), last = int(range[2]) }):up(); end
	return el;
end

function log_methods:positions_element()
	local el = st.stanza("positions", { xmlns = xmlns_receipts });
	if self.space.data.policy["read-positions"] == "true" then
		for jid, position in pairs(position_store:get(self.key) or {}) do
			if position.seq and self:has(jid) then el:add_child(position_element(jid, position)); end
		end
	end
	return el;
end

-- How far a member's server has got (Server Delivery Receipts, section 8)
function log_methods:report(jid, seq, missing)
	local all = position_store:get(self.key) or {};
	local old = all[jid];
	if old and old.seq and seq < old.seq or seq > self:state().seq then return; end
	all[jid] = { seq = seq, missing = missing };
	position_store:set(self.key, all);
	self.dirty = self.dirty or {};
	self.dirty[jid] = all[jid];
	if self.position_timer then return; end
	self.position_timer = true;
	module:add_timer(position_interval, function ()
		self.position_timer = nil;
		local dirty = self.dirty;
		self.dirty = nil;
		local accounts = self:accounts();
		-- With more, clients ask for them
		if self.deleted or self.space.deleted or not dirty or not next(dirty) or #accounts > 100 then return; end
		local positions = st.stanza("positions", { xmlns = xmlns_receipts });
		for account, position in pairs(dirty) do
			if self:has(account) then positions:add_child(position_element(account, position)); end
		end
		local message = self:message(new_id(), {}):add_child(positions):tag("no-store", { xmlns = xmlns_hints }):up();
		self:deliver(message, accounts);
	end);
end

-- A member's server has stored everything up to 'seq' (section 11.5)
function log_methods:stored(jid, seq)
	local all = stored_store:get(self.key) or {};
	if seq <= (all[jid] or 0) or seq > self:state().seq then return; end
	all[jid] = seq;
	stored_store:set(self.key, all);
	if self.prune_timer then return; end
	self.prune_timer = true;
	module:add_timer(position_interval, function ()
		self.prune_timer = nil;
		if not self.deleted and not self.space.deleted then self:prune(); end
	end);
end

-- Deletes the entries that all who may see them have, and those that are too old
function log_methods:prune()
	local stored, audience = stored_store:get(self.key) or {}, self:audience();
	local oldest, youngest = now() - log_max_age, now() - log_min_age;
	local found = {};
	for id, _, when, with in log_store:find(self.key, {}) or function () end do
		if when > youngest then break; end
		local seq, needed = tonumber(with) or 0, false;
		if when > oldest then
			for jid, member in pairs(audience) do
				if member.since <= seq and (stored[jid] or 0) < seq then needed = true; break; end
			end
		end
		if not needed then found[#found+1] = id; end
	end
	if #found == 0 then return; end
	self.space:save(); -- the last number must not be lost with the entries
	for _, id in ipairs(found) do log_store:delete(self.key, { key = id }); end
end

function log_methods:purge()
	self.deleted = true;
	self.mls:discard();
	position_store:set(self.key, nil);
	stored_store:set(self.key, nil);
	mls_store:set(self.key, nil);
	log_store:delete(self.key);
end

-- Channels ---------------------------------------------------------------------------
--
-- The address that messages are sent to. Open channels use the log of the space,
-- private ones have their own.
--   space, id, key (for stores), jid, log

local channel_methods = {};
local channel_mt = { __index = channel_methods };

function channel_methods:data() return self.space.data.channels[self.id]; end

function channel_methods:exists() return not self.space.deleted and self:data() ~= nil; end

function channel_methods:has(jid) return self:exists() and self.log:has(jid); end

function channel_methods:may_send(jid)
	local member = self.space.data.members[jid];
	if not member or not self:has(jid) then return false; end
	local data = self:data();
	return rank[member.role] >= rank[data.send] and not data.blocked[jid];
end

function channel_methods:message(id, attr) return self.log:message(id, attr, self.jid); end
function channel_methods:deliver(message, accounts) return self.log:deliver(message, accounts); end
function channel_methods:append(id, attr, children) return self.log:append(id, attr, children, self.jid); end
function channel_methods:post(id, attr, children) return self.log:post(id, attr, children, self.jid); end

-- Spaces --------------------------------------------------------------------------------

-- data: { details (the encrypted info), info (readable, from earlier versions), policy,
--   members = { [jid] = { role, since, joined } }, used = { [id] = true } (IDs of channels that were),
--   invited = { [jid] = { id, inviter, time, offered } }, requested = { [jid] = { time } },
--   banned = { [jid] = true }, link, trouble = { [jid] = { since, kind } },
--   version, seq, expiring_since (time of the first message that expires),
--   channels = { [id] = {
--     private, details, send, expire, blocked = { [jid] = true } (also of accounts that have left),
--     and private ones only: admit, accounts = { [jid] = { since } }, banned = { [jid] = true }, version, seq, expiring_since } },
--   outbox = { { channel, seq, time, message } } (entries that belong to this state and may not be in the logs yet),
--   erasing = { [id] = true } (deleted open channels whose messages are still being deleted),
--   unconfirmed = { [key] = { jid, channel, reason, actor, time } } (accounts that don't know yet that they are out) }
-- It can be replaced at any time, so nothing may hold on to it while it waits.
local space_methods = {};
local space_mt = { __index = space_methods };
local loaded = cache.new(module:get_option_number("group_service_cache_size", 1000));

local function init_space(localpart, data)
	local space = setmetatable({
		localpart = localpart, jid = localpart.."@"..host, data = data;
		messages = cache.new(200), invites = cache.new(200);
		private_logs = {}, handles = {};
	}, space_mt);
	space.log = new_log(space);
	return space;
end

-- The log of a channel
function space_methods:log_of(id)
	if not self.data.channels[id].private then return self.log; end
	local log = self.private_logs[id];
	if not log then
		log = new_log(self, id);
		self.private_logs[id] = log;
	end
	return log;
end

function space_methods:channel(id)
	if not id or not self.data.channels[id] then return nil; end
	local channel = self.handles[id];
	if not channel then
		channel = setmetatable({ space = self, id = id, key = self.localpart.."/"..id, jid = self.jid.."/"..id, log = self:log_of(id), dirty = {} }, channel_mt);
		self.handles[id] = channel;
	end
	return channel;
end

-- Calls callback(log) for the log of the space and for each private channel, or only for
-- those that an account can read
function space_methods:each_log(callback, jid)
	if not jid or self.log:has(jid) then callback(self.log); end
	for _, id in ipairs(sorted_keys(self.data.channels)) do
		local channel = self.data.channels[id];
		if channel and channel.private and (not jid or channel.accounts[jid]) then callback(self:log_of(id)); end
	end
end

function space_methods:save()
	if self.deleted then return; end
	local ok, err = states:set(self.localpart, self.data);
	if not ok then error("Could not store space "..self.jid..": "..tostring(err)); end
end

local function get_space(localpart)
	if not localpart then return nil; end
	local space = loaded:get(localpart);
	if space then return space; end
	local data = states:get(localpart);
	if not data then return nil; end
	space = init_space(localpart, data);
	-- From versions that did not have a type, or remember the IDs of channels
	data.used = data.used or {};
	local count = 0;
	for id in pairs(data.channels) do data.used[id], count = true, count + 1; end
	data.policy.type = data.policy.type or (count == 1 and "groupchat" or "space");
	-- A crash can have prevented entries of the last change from being stored
	local missed = {};
	for _, item in ipairs(data.outbox or {}) do
		local log = not item.channel and space.log or data.channels[item.channel] and space:log_of(item.channel);
		if log and log:last_stored() < item.seq then
			module:log("warn", "Entry %d of %s was missing", item.seq, log.jid);
			local message = log:store({ seq = item.seq, time = item.time, message = st.deserialize(item.message) });
			if message then missed[#missed+1] = { log, message }; end
		end
	end
	data.outbox = nil;
	space:each_log(function (log) log:recover(); end);
	loaded:set(localpart, space);
	for _, item in ipairs(missed) do item[1]:deliver(item[2]); end
	for id in pairs(data.erasing) do space:erase_channel(id); end
	return space;
end

function space_methods:admins()
	local list = {};
	for jid, member in pairs(self.data.members) do
		if rank[member.role] >= rank.admin then list[#list+1] = jid; end
	end
	return list;
end

-- For other modules on this host, such as mod_group_calls. Fired after everything about the
-- change was sent: members, roles, policy, channels or MLS devices differ, or the space is deleted.
function space_methods:changed(kind)
	module:fire_event("space-changed", { space = self, kind = kind });
end

-- luacheck: globals get_space_by_localpart
function get_space_by_localpart(localpart) return get_space(localpart); end

function space_methods:encrypted() return self.data.policy.encryption == "mls"; end

-- Whether the account has a right, which is a role or the name of a policy
function space_methods:may(jid, right)
	local member = self.data.members[jid];
	if not member then return false; end
	return rank[member.role] >= (rank[right] or rank[self.data.policy[right]]);
end

-- Whether the account may know that the channel exists
function space_methods:knows(jid, id)
	local channel = self.data.channels[id or ""];
	if not channel or not self.data.members[jid] then return false; end
	return not channel.private or channel.accounts[jid] ~= nil or self:may(jid, "admin");
end

-- State as XML -------------------------------------------------------------------------

-- Adds what describes the space to people, which the server can't read
local function add_info(el, data)
	if data.details then
		el:text_tag("details", data.details, { xmlns = xmlns_groups });
	elseif data.info and next(data.info) then -- from an earlier version
		local info = st.stanza("info", { xmlns = xmlns_groups });
		if data.info.name then info:text_tag("name", data.info.name); end
		if data.info.description then info:text_tag("description", data.info.description); end
		if data.info.avatar then info:tag("avatar", data.info.avatar):up(); end
		el:add_child(info);
	end
	return el;
end

local function policy_element(policy, only)
	local attr = { xmlns = xmlns_groups };
	for _, name in ipairs(policy_order) do
		if not only or only[name] then attr[name] = policy[name]; end
	end
	return st.stanza("policy", attr);
end

local function member_element(jid, attr)
	attr.xmlns, attr.jid = xmlns_groups, jid;
	return st.stanza("member", attr);
end

local function admin_member(self, jid)
	local data = self.data;
	if data.banned[jid] then return member_element(jid, { status = "banned" });
	elseif data.members[jid] then return member_element(jid, { status = "member" });
	elseif data.requested[jid] then return member_element(jid, { status = "requested" });
	elseif data.invited[jid] then return member_element(jid, { status = "invited" });
	end
	return member_element(jid, { status = "none" });
end

-- opts: full (also the attributes that have their default value), numbers (of the log, for
-- the audience), version, banned (for admins only)
function space_methods:channel_element(name, id, opts)
	local channel = self.data.channels[id];
	local el = st.stanza(name, {
		xmlns = xmlns_groups, id = id, private = channel.private and "true" or nil;
		version = opts.version and channel.private and int(channel.version) or nil;
		seq = opts.numbers and channel.private and int(channel.seq) or nil;
	});
	for key, default in pairs(default_channel) do
		if (opts.full or channel[key] ~= default) and (key ~= "admit" or channel.private) then el.attr[key] = channel[key]; end
	end
	if channel.details then
		el:text_tag("details", channel.details, { xmlns = xmlns_groups });
	else
		for _, key in ipairs(readable_attributes) do el.attr[key] = channel[key]; end
	end
	local audience = channel.private and channel.accounts or self.data.members;
	if channel.private then
		for _, jid in ipairs(sorted_keys(audience)) do el:tag("account", { jid = jid, since = int(audience[jid].since) }):up(); end
	end
	for _, jid in ipairs(sorted_keys(channel.blocked)) do
		if audience[jid] then el:tag("blocked", { jid = jid }):up(); end
	end
	if opts.banned and channel.private then
		for _, jid in ipairs(sorted_keys(channel.banned)) do el:tag("banned", { jid = jid }):up(); end
	end
	return el;
end

function space_methods:link_element()
	return st.stanza("new-link", { xmlns = xmlns_groups, token = self.data.link });
end

-- Administrative data, for admins and owners only and without a number (section 10.1).
-- elements(jid) returns those for one admin.
function space_methods:tell_admins(actor, elements)
	for _, jid in ipairs(self:admins()) do
		local list = type(elements) == "function" and elements(jid) or elements;
		if #list > 0 then
			local message = self.log:message(new_id(), { actor = actor, stamp = datetime.datetime() });
			local change = st.stanza("change", { xmlns = xmlns_groups });
			for _, el in ipairs(list) do change:add_child(el); end
			message.tags[1]:add_child(change);
			self.log:deliver(message:tag("no-store", { xmlns = xmlns_hints }):up(), { jid });
		end
	end
end

-- Parsing ---------------------------------------------------------------------------------

-- The content of <details/> or <picture/>: what a client has encrypted. "" deletes it.
local function parse_sealed(el, limit)
	local text = (el:get_text() or ""):gsub("%s+", "");
	if text == "" then return ""; end
	if #text > limit then return nil, mkerr("modify", "not-acceptable", nil, nil, "Too large"); end
	-- At least a nonce and a tag
	local raw = base64.decode(text);
	if not raw or #raw < 28 or base64.encode(raw) ~= text then return nil, mkerr("modify", "bad-request", nil, nil, "Not Base64"); end
	return text;
end

local function parse_boolean(value) return ({ ["true"] = "true", ["1"] = "true", ["false"] = "false", ["0"] = "false" })[value]; end

local function parse_number(value)
	local n = value:match("^%d+$") and #value < 11 and tonumber(value);
	return n and n <= 4294967295 and int(n) or nil;
end

local function parse_policy(el)
	local changes = {};
	for _, name in ipairs(policy_order) do
		local value = el.attr[name];
		if value then
			if name == "type" then
				value = (value == "groupchat" or value == "space") and value or nil;
			elseif name == "approval" or name == "read-positions" then
				value = parse_boolean(value);
			elseif not policy_values[name][value] then
				value = nil;
			end
			if not value then return nil, mkerr("modify", "bad-request", nil, nil, "Invalid value of "..name); end
			changes[name] = value;
		end
	end
	return changes;
end

-- The attributes given, with "" for texts that are to be deleted
local function parse_channel(el)
	for _, child in ipairs(el.tags) do
		if child.name == "blocked" or child.name == "banned" then
			return nil, mkerr("modify", "bad-request", nil, nil, "Restrictions have changes of their own");
		end
	end
	local changes = {};
	for _, name in ipairs(readable_attributes) do
		if el.attr[name] then return nil, mkerr("modify", "bad-request", nil, nil, "Names have to be encrypted, in <details/>"); end
	end
	local details = get_child(el, "details");
	if details then
		local text, err = parse_sealed(details, max_details);
		if not text then return nil, err; end
		changes.details = text;
	end
	for name in pairs(default_channel) do
		local value = el.attr[name];
		if value then
			if name == "expire" then
				value = parse_number(value);
			elseif not threshold[value] then
				value = nil;
			end
			if not value then return nil, mkerr("modify", "bad-request", nil, nil, "Invalid value of "..name); end
			changes[name] = value;
		end
	end
	if el.attr.private then
		changes.private = parse_boolean(el.attr.private);
		if not changes.private then return nil, mkerr("modify", "bad-request", nil, nil, "Invalid value of private"); end
	end
	return changes;
end

local function account_jid(jid)
	jid = jid and jid_prep(jid);
	if jid and jid:find("@", 1, true) and not jid_resource(jid) then return jid; end
end

-- Changes ------------------------------------------------------------------------------------
--
-- A request can concern several logs. Everything is first applied to the state, while
-- 'c' collects what follows from it, and then recorded at once:
--   log                  elements for the entry in the space's log
--   channels[id]         the same for each private channel
--   (an element can also be a function that returns it once the numbers are known)
--   added[jid]           became a member
--   admitted[id][jid]    was admitted to a private channel
--   left[jid], out[id][jid]  is no longer in the audience of the space or a private channel
--   created              IDs of new channels in the order of the request
--   gone[id]             accounts that were in a deleted private channel
--   deleted[id]          deleted open channels
--   bans[id]             the ban list of the private channel has changed
--   admin                JIDs whose administrative data have changed
--   new_link, clear_positions
--   told                 { jid, reason, channel ID or nil } for accounts that have to be told

local function new_effects()
	return {
		log = {}, channels = {}, added = {}, admitted = {}, left = {}, out = {}, created = {};
		gone = {}, deleted = {}, bans = {}, admin = {}, told = {}, invite = {}, already = {};
	};
end

local function entries_of(c, id)
	c.channels[id] = c.channels[id] or {};
	return c.channels[id];
end

local function mark(t, id, jid)
	t[id] = t[id] or {};
	t[id][jid] = true;
end

local function simple(name, attr)
	attr.xmlns = xmlns_groups;
	return st.stanza(name, attr);
end

function space_methods:count()
	local n = 0;
	for _ in pairs(self.data.members) do n = n + 1; end
	return n;
end

local function delete_channel(space, id, c)
	local channel = space.data.channels[id];
	space.data.channels[id] = nil;
	if channel.private then
		c.gone[id], c.channels[id], c.bans[id] = channel.accounts, nil, nil;
		for jid in pairs(channel.accounts) do c.told[#c.told+1] = { jid, "deleted", id }; end
	else
		c.deleted[id], space.data.erasing[id] = true, true;
		c.log[#c.log+1] = simple("delete-channel", { id = id });
	end
end

-- Takes an account out of a private channel
local function take_out(space, id, jid, c)
	local channel = space.data.channels[id];
	channel.accounts[jid] = nil;
	mark(c.out, id, jid);
	table.insert(entries_of(c, id), simple("exclude", { channel = id, jid = jid }));
	if next(channel.accounts) == nil then delete_channel(space, id, c); end
end

local function let_in(space, id, jid, c)
	space.data.channels[id].accounts[jid] = { since = 0 }; -- set when the entry has its number
	mark(c.admitted, id, jid);
	table.insert(entries_of(c, id), simple("admit", { channel = id, jid = jid }));
end

-- Ends a membership, and with it the access to all channels
local function drop_member(space, jid, c)
	local data = space.data;
	local member = data.members[jid];
	data.members[jid], data.trouble[jid] = nil, nil;
	c.left[jid] = true;
	c.log[#c.log+1] = simple("remove", { jid = jid });
	for _, id in ipairs(sorted_keys(data.channels)) do
		local channel = data.channels[id];
		if channel.private and channel.accounts[jid] then take_out(space, id, jid, c); end
	end
	if data.link and rank[member.role] >= rank.admin then
		data.link, c.new_link = token(), true;
	end
end

-- A higher role also ends restrictions
local function set_role(space, jid, role, c)
	space.data.members[jid].role = role;
	c.log[#c.log+1] = simple("role", { jid = jid, role = role });
	for id, channel in pairs(space.data.channels) do
		if rank[role] >= rank.admin then channel.blocked[jid] = nil; end
		if role == "owner" and channel.private and channel.banned[jid] then
			channel.banned[jid], c.bans[id] = nil, true;
		end
	end
end

-- Makes sure that there is an owner
local function succession(space, c)
	local best_jid, best;
	for jid, member in pairs(space.data.members) do
		if member.role == "owner" then return; end
		if not best or rank[member.role] > rank[best.role]
		or member.role == best.role and member.since < best.since then
			best_jid, best = jid, member;
		end
	end
	if best then set_role(space, best_jid, "owner", c); end
end

-- What somebody who returns is still blocked from
local function block_elements(space, jid, private_id)
	local list = {};
	for _, id in ipairs(private_id and { private_id } or sorted_keys(space.data.channels)) do
		local channel = space.data.channels[id];
		if (private_id or not channel.private) and channel.blocked[jid] then
			list[#list+1] = simple("block-posting", { channel = id, jid = jid });
		end
	end
	return list;
end

local function change_element(list)
	local change = st.stanza("change", { xmlns = xmlns_groups });
	for _, el in ipairs(list) do change:add_child(type(el) == "function" and el() or el); end
	return change;
end

local function told_key(jid, channel) return jid.." "..(channel or ""); end

-- Tells an account's server that a membership or the access to a channel has ended, and
-- repeats this every hour until it is confirmed
function space_methods:tell_removed(item)
	local key = told_key(item.jid, item.channel);
	request(self.jid, item.jid, st.stanza("removed", {
		xmlns = xmlns_groups, reason = item.reason, channel = item.channel, actor = item.actor;
	})):next(function () return true; end, function (e)
		module:log("info", "Could not tell %s about the end of the access to %s: %s", item.jid, self.jid, reason(e));
		return type(e) == "table" and e.type ~= "wait" and e.condition ~= "remote-server-timeout" and e.condition ~= "remote-server-not-found";
	end):next(function (done)
		local current = self.data.unconfirmed[key];
		if done and current and current.id == item.id then
			self.data.unconfirmed[key] = nil;
			self:save();
		end
	end):next(nil, function (e) module:log("error", "Telling %s: %s", item.jid, reason(e)); end);
end

-- Records a change that has been applied to the state: gives the entries their numbers,
-- issues the MLS proposals, and stores everything. Returns a function that sends it out.
function space_methods:record(actor, c)
	local data = self.data;
	succession(self, c);
	local items, touched, release = {}, {}, {};

	-- If this discards an MLS group, an entry of its own comes first
	if #c.log > 0 then
		local proposals = self.log:mls_changes();
		for jid in pairs(c.added) do data.members[jid].since = data.seq + 1; end
		items[#items+1] = self.log:prepare(nil, { actor = actor }, proposals, change_element(c.log));
		touched[#touched+1] = self.log;
	end
	for _, id in ipairs(sorted_keys(c.channels)) do
		local log, list = self:log_of(id), c.channels[id];
		local proposals = log:mls_changes();
		local channel = data.channels[id];
		local admitted = false;
		for _, jid in ipairs(sorted_keys(c.admitted[id] or {})) do
			if channel.accounts[jid] then
				channel.accounts[jid].since, admitted = channel.seq + 1, true;
				for _, el in ipairs(block_elements(self, jid, id)) do list[#list+1] = el; end
			end
		end
		-- So that the new reader needs no further request. Never with the bans, everybody gets the same.
		if admitted then list[#list+1] = self:channel_element("channel", id, { full = true }); end
		items[#items+1] = log:prepare(nil, { actor = actor }, proposals, change_element(list));
		touched[#touched+1] = log;
	end

	-- Those who have left
	for id, accounts in pairs(c.out) do
		local log = data.channels[id] and self:log_of(id);
		for jid in pairs(log and accounts or {}) do
			if not log:has(jid) then
				log.mls:forget(jid);
				log:drop_account(jid);
			end
		end
	end
	for jid in pairs(c.left) do
		if self.log.mls:forget(jid) then release[#release+1] = jid; end
		self.log:drop_account(jid);
	end
	if c.clear_positions then
		self:each_log(function (log) log:clear_positions(); end);
	end
	for _, log in ipairs(touched) do
		if next(log.mls.data) then log.mls:save(); end
	end
	for _, ids in ipairs { c.gone, c.deleted } do
		for id in pairs(ids) do
			local log = self.private_logs[id];
			if ids == c.gone then (log or new_log(self, id)):purge(); end
			self.private_logs[id], self.handles[id] = nil, nil;
		end
	end

	-- One message to each account for everything that has ended
	local told = {};
	for _, t in ipairs(c.told) do
		local jid, why, id = t[1], t[2], t[3];
		local channel = data.channels[id or ""];
		local still_out = not id and not data.members[jid]
			or id and data.members[jid] and not (channel and channel.accounts[jid]);
		if still_out then
			local item = { id = new_id(), jid = jid, channel = id, reason = why, actor = actor, time = now() };
			data.unconfirmed[told_key(jid, id)] = item;
			told[#told+1] = item;
		end
	end
	for id, accounts in pairs(c.admitted) do
		for jid in pairs(accounts) do data.unconfirmed[told_key(jid, id)] = nil; end
	end

	-- The state is what counts. If not all entries get into the logs, get_space adds them later.
	data.outbox = {};
	for i, item in ipairs(items) do
		data.outbox[i] = { channel = item.log.channel, seq = item.seq, time = item.time, message = st.preserialize(item.message) };
	end
	self:save();
	local messages, complete = {}, true;
	for i, item in ipairs(items) do
		local message, err = item.log:store(item);
		if message then
			messages[i] = { item.log, message };
		else
			module:log("error", "Could not store entry of %s: %s", item.log.jid, err);
			messages[i], complete = { item.log, item.message }, false;
		end
	end
	if complete then data.outbox = nil; end

	return function ()
		for _, m in ipairs(messages) do m[1]:deliver(m[2]); end
		local current = self.data;
		local general = {};
		for _, jid in ipairs(c.admin) do general[#general+1] = admin_member(self, jid); end
		if c.new_link then general[#general+1] = self:link_element(); end
		local concerned = {};
		for _, ids in ipairs { c.channels, c.bans, c.gone } do
			for id in pairs(ids) do concerned[id] = true; end
		end
		self:tell_admins(actor, function (admin)
			local list = {};
			for _, el in ipairs(general) do list[#list+1] = st.clone(el); end
			for _, id in ipairs(sorted_keys(concerned)) do
				local channel = current.channels[id];
				if channel and (c.bans[id] or not channel.accounts[admin]) then
					list[#list+1] = self:channel_element("channel", id, { full = true, banned = true });
				elseif not channel and not (c.gone[id] or {})[admin] then
					list[#list+1] = simple("delete-channel", { id = id });
				end
			end
			return list;
		end);
		for _, item in ipairs(told) do self:tell_removed(item); end
		for _, jid in ipairs(release) do self.log.mls:release(jid); end
		for id in pairs(c.deleted) do self:erase_channel(id); end
		self:changed("state");
	end;
end

-- Deletes the content of the messages of an open channel that does not exist any more. This can
-- take a while, so it is done in steps. handle_archive hides what is left until then.
function space_methods:erase_channel(id)
	local address = self.jid.."/"..id;
	local function step(after)
		if self.deleted then return; end
		local count, last, found = 0, nil, {};
		for key, message in log_store:find(self.log.key, { after = after, limit = 200 }) or function () end do
			count, last = count + 1, key;
			if message.attr.from == address and not message:get_child("entry", xmlns_groups).attr.deleted then
				found[#found+1] = { key, message };
			end
		end
		for _, item in ipairs(found) do self.log:erase(item[1], item[2]); end
		if count == 200 then
			module:add_timer(0.05, function () step(last); end);
		else
			self.data.erasing[id] = nil;
			self:save();
		end
	end
	step(nil);
end

-- Membership --------------------------------------------------------------------------------

function space_methods:update_index()
	local index = open_spaces:get("open") or {};
	local is_open = self.data and self.data.policy.join == "open" or nil;
	if index[self.localpart] ~= is_open then
		index[self.localpart] = is_open;
		open_spaces:set("open", index);
	end
end

function space_methods:destroy(actor)
	local data = self.data;
	module:log("info", "Space %s is deleted", self.jid);
	local concerned = {};
	for _, list in ipairs { data.members, data.invited, data.requested } do
		for jid in pairs(list) do concerned[jid] = true; end
	end
	self.deleted, data.policy.join = true, "invite";
	self:update_index();
	loaded:set(self.localpart, nil);
	states:set(self.localpart, nil);
	self:each_log(function (log) log:purge(); end);
	picture_store:set(self.localpart, nil);
	for jid in pairs(concerned) do
		request(self.jid, jid, st.stanza("removed", { xmlns = xmlns_groups, reason = "deleted", actor = actor })):next(nil, function () end);
	end
	self:changed("deleted");
end

-- valid() is asked once the KeyPackages are there, recorded() is called before
-- anything is delivered
function space_methods:add_member(jid, options)
	local ready = promise.resolve();
	if self:encrypted() and self.log.mls:exists() then ready = self.log.mls:refresh(jid); end
	return ready:next(function ()
		local data = self.data;
		if data.members[jid] then
			if options.recorded then options.recorded(); end
			return;
		end
		if self.deleted or data.banned[jid] or not options.valid() then
			return promise.reject(mkerr("cancel", "item-not-found"));
		elseif self:count() >= max_members then
			return promise.reject(mkerr("wait", "resource-constraint", nil, nil, "The space is full"));
		end
		local c = new_effects();
		if data.invited[jid] or data.requested[jid] then c.admin[1] = jid; end
		data.invited[jid], data.requested[jid], data.trouble[jid] = nil, nil, nil;
		for key, item in pairs(data.unconfirmed) do
			if item.jid == jid then data.unconfirmed[key] = nil; end
		end
		data.members[jid] = { role = "member", since = 0, joined = now() };
		c.added[jid] = true;
		c.log = block_elements(self, jid);
		table.insert(c.log, 1, simple("add", { jid = jid, role = "member" }));
		local send = self:record(options.actor, c);
		if options.recorded then options.recorded(); end
		send();
	end);
end

-- Leaving, and removal by the service itself
function space_methods:end_membership(jid, actor, notify_reason, recorded)
	local c = new_effects();
	drop_member(self, jid, c);
	if not next(self.data.members) then
		if recorded then recorded(); end
		return self:destroy(actor);
	end
	if notify_reason then c.told[#c.told+1] = { jid, notify_reason }; end
	local send = self:record(actor, c);
	if recorded then recorded(); end
	send();
end

-- Offers membership. Resolves to "accepted", "pending" or "failed".
function space_methods:offer(jid)
	local invite = self.data.invited[jid];
	return request(self.jid, jid, add_info(st.stanza("offer", { xmlns = xmlns_groups, type = self.data.policy.type, inviter = invite.inviter,
		expires = datetime.datetime(math.floor(invite.time + invite_lifetime)) }), self.data)):next(function (reply)
			local offered = reply:get_child("offered", xmlns_groups);
			if not offered then return "failed"; end
			local current = self.data.invited[jid];
			if current and current.id == invite.id then
				current.offered = true;
				self:save();
			end
			return offered.attr.status == "accepted" and "accepted" or "pending";
		end, function (e)
			module:log("info", "Could not offer %s to %s: %s", self.jid, jid, reason(e));
			-- The server may only be unreachable at the moment, then the offer is repeated
			return type(e) == "table" and (e.type == "wait" or e.condition == "remote-server-timeout") and "pending" or "failed";
		end);
end

-- The tables with the state can be replaced at any time, so invitations are compared by ID
function space_methods:is_invited(jid, invite)
	local current = self.data.invited[jid];
	return current ~= nil and current.id == invite.id;
end

function space_methods:settle_offer(jid, status)
	local invite = self.data.invited[jid];
	if self.deleted or not invite then return; end
	if status == "failed" then
		self.data.invited[jid] = nil;
		self:save();
		self:tell_admins(nil, { admin_member(self, jid) });
	elseif status == "accepted" then
		self:add_member(jid, {
			actor = invite.inviter;
			valid = function () return self:is_invited(jid, invite); end;
		}):next(nil, function (e) module:log("warn", "Could not add %s to %s: %s", jid, self.jid, reason(e)); end);
	end
end

-- Offers membership to several accounts and calls answer(statuses) as soon as
-- all have answered, or after a while. Only then are members added.
function space_methods:invite(list, answer)
	local statuses, open, answered = {}, #list, false;
	local function finish()
		if answered then return; end
		answered = true;
		answer(statuses);
		for _, jid in ipairs(list) do
			if statuses[jid] then self:settle_offer(jid, statuses[jid]); end
		end
	end
	for _, jid in ipairs(list) do
		self:offer(jid):next(function (status)
			statuses[jid] = status;
			open = open - 1;
			if answered then self:settle_offer(jid, status); elseif open == 0 then finish(); end
		end):next(nil, function (e) module:log("error", "Inviting %s: %s", jid, reason(e)); end);
	end
	if open == 0 then finish(); else module:add_timer(offer_wait, finish); end
end

-- Requests -------------------------------------------------------------------------------------

local function reply_with(origin, stanza, el)
	local reply = st.reply(stanza);
	if el then reply:add_child(el); end
	origin.send(reply);
	return true;
end

local function not_found() return mkerr("cancel", "item-not-found"); end
local function forbidden(text) return mkerr("auth", "forbidden", nil, nil, text); end

local function may_create(jid)
	local _, domain = jid_split(jid);
	if restrict_creation == false then return true; end
	if restrict_creation == "local" and (prosody.hosts[domain] and prosody.hosts[domain].type == "local"
	or host:sub(-#domain - 1) == "."..domain) then return true; end
	return module:get_option_inherited_set("admins", {}):contains(jid);
end

-- Returns the new channel, or nil and an error. 'accounts' are those in the audience of a private one.
local function make_channel(space, changes, accounts, c)
	local data = space.data;
	local count = 0;
	for _ in pairs(data.channels) do count = count + 1; end
	if count >= max_channels then return nil, mkerr("wait", "resource-constraint", nil, nil, "The space has too many channels"); end
	local id = c.wanted_id;
	c.wanted_id = nil;
	if id then
		if #id < 8 or #id > 32 or not id:match("^[a-z0-9]+$") then return nil, mkerr("modify", "bad-request", nil, nil, "Invalid channel ID"); end
		if data.channels[id] or data.erasing[id] or (data.used or {})[id] then
			return nil, mkerr("cancel", "conflict", nil, nil, "This channel ID is taken");
		end
	else repeat
		-- 62 bits, so that an ID is never used again
		id = random_bytes(24):gsub("[\252-\255]", ""):sub(1, 12):gsub(".", function (char)
			local n = char:byte() % 36;
			return string.char(n < 10 and 48 + n or 87 + n);
		end);
	until #id == 12 and not data.channels[id] and not data.erasing[id]; end
	data.used = data.used or {};
	data.used[id] = true;
	local channel = { blocked = {}, details = changes.details ~= "" and changes.details or nil };
	for name, default in pairs(default_channel) do channel[name] = changes[name] or default; end
	if changes.private == "true" then
		channel.private, channel.version, channel.seq = true, 0, 0;
		channel.banned, channel.accounts = {}, {};
		for _, jid in ipairs(accounts) do channel.accounts[jid] = { since = 1 }; end
	else
		channel.admit = nil;
	end
	data.channels[id] = channel;
	c.created[#c.created+1] = id;
	table.insert(channel.private and entries_of(c, id) or c.log, function () return space:channel_element("new-channel", id, {}); end);
	return channel;
end

-- What the reply says about new and changed channels
function space_methods:result_channels(c)
	local list, seen = {}, {};
	local function add(id)
		local channel = self.data.channels[id];
		if not channel or seen[id] then return; end
		seen[id] = true;
		list[#list+1] = simple("channel", {
			id = id, private = channel.private and "true" or nil, version = channel.private and int(channel.version) or nil;
		});
	end
	for _, id in ipairs(c.created) do add(id); end
	for _, ids in ipairs { c.channels, c.bans } do
		for _, id in ipairs(sorted_keys(ids)) do add(id); end
	end
	return list;
end

local function handle_create(origin, stanza, el)
	local creator = stanza.attr.from;
	if jid_resource(creator) or not creator:find("@", 1, true) then return send_error(origin, stanza, forbidden("Sent by a client")); end
	if not may_create(creator) then return send_error(origin, stanza, mkerr("cancel", "not-allowed")); end
	local details_el, policy_el = get_child(el, "details"), get_child(el, "policy");
	local details, err, policy = nil, nil, {};
	if get_child(el, "info") then return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "Info has to be encrypted, in <details/>")); end
	if details_el then details, err = parse_sealed(details_el, max_details); end
	if err then return send_error(origin, stanza, err); end
	if policy_el then policy, err = parse_policy(policy_el); end
	if err then return send_error(origin, stanza, err); end
	local invite, status, channels, any_open = {}, {}, {}, false;
	for child in el:childtags("channel") do
		local changes;
		changes, err = parse_channel(child);
		if err then return send_error(origin, stanza, err); end
		changes.id = child.attr.id;
		if get_child(child, "account") or changes.private ~= "true" and changes.admit then
			return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "Invalid channel"));
		end
		channels[#channels+1] = changes;
		any_open = any_open or changes.private ~= "true";
	end
	policy.type = policy.type or #channels == 0 and "groupchat" or "space";
	if #channels == 0 then channels, any_open = { {} }, true; end
	if policy.type == "groupchat" and #channels > 1 then return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "A group chat has one channel")); end
	if not any_open then return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "One channel has to be open")); end
	for child in el:childtags("member") do
		local jid = account_jid(child.attr.jid);
		if not jid then return send_error(origin, stanza, mkerr("modify", "jid-malformed")); end
		if jid ~= creator and not status[jid] then
			status[jid] = "invited";
			invite[#invite+1] = jid;
		end
	end
	if #invite >= max_members or #invite > invites_per_hour then return send_error(origin, stanza, mkerr("wait", "resource-constraint")); end

	local data = {
		details = details ~= "" and details or nil, info = {}, policy = {}, channels = {}, seq = 0, version = 0, created = now();
		members = { [creator] = { role = "owner", since = 0, joined = now() } };
		invited = {}, requested = {}, banned = {}, trouble = {}, erasing = {}, unconfirmed = {};
	};
	local c = new_effects();
	c.added[creator] = true;
	c.log[1] = simple("add", { jid = creator, role = "owner" });
	if data.details then c.log[2] = st.stanza("details", { xmlns = xmlns_groups }):text(data.details); end
	for k, v in pairs(default_policy) do data.policy[k] = policy[k] or v; end
	data.policy.type = policy.type;
	c.log[#c.log+1] = policy_element(data.policy);
	if data.policy.join == "link" then data.link = token(); end
	for _, jid in ipairs(invite) do data.invited[jid] = { id = new_id(), inviter = creator, time = now() }; end

	local space = init_space((random_bytes(16):gsub(".", function (char) return ("%02x"):format(char:byte()); end)), data);
	for _, changes in ipairs(channels) do
		c.wanted_id = changes.id;
		local ok, channel_err = make_channel(space, changes, { creator }, c);
		if not ok then return send_error(origin, stanza, channel_err); end
	end
	local send = space:record(creator, c);
	loaded:set(space.localpart, space);
	space:update_index();
	module:log("info", "%s created %s", creator, space.jid);

	space:invite(invite, function (statuses)
		local created = st.stanza("created", { xmlns = xmlns_groups, jid = space.jid, version = "1" });
		for _, channel in ipairs(space:result_channels(c)) do created:add_child(channel); end
		for _, jid in ipairs(invite) do
			created:tag("member", { jid = jid, status = statuses[jid] == "failed" and "failed" or "invited" }):up();
		end
		reply_with(origin, stanza, created);
		send();
	end);
	return true;
end

-- [type:name] = function (space, origin, stanza, element, bare JID of the sender)
local handlers = {}; -- for the space
local channel_handlers = {}; -- for a channel; the first argument is the channel

-- Requests that come from the account server
handlers["set:accept"] = function (space, origin, stanza, el, from)
	local data = space.data;
	if data.members[from] then return reply_with(origin, stanza); end
	local invite = data.invited[from];
	if not invite or invite.time < now() - invite_lifetime then return send_error(origin, stanza, not_found()); end
	space:add_member(from, {
		actor = invite.inviter;
		valid = function () return space:is_invited(from, invite); end;
		recorded = function () reply_with(origin, stanza); end;
	}):next(nil, function (e) send_error(origin, stanza, e); end);
end

local function may_join(space, jid, given)
	local data = space.data;
	if data.banned[jid] then return false; end
	return data.members[jid] or data.invited[jid] or data.policy.join == "open"
		or data.policy.join == "link" and given ~= nil and given == data.link;
end

handlers["set:join"] = function (space, origin, stanza, el, from)
	local data = space.data;
	if not may_join(space, from, el.attr.token) then return send_error(origin, stanza, not_found()); end
	local function joined(status)
		return function () reply_with(origin, stanza, st.stanza("joined", { xmlns = xmlns_groups, status = status })); end
	end
	if data.members[from] then return joined("member")(); end
	if data.policy.approval == "true" and not data.invited[from] then
		local count = 0;
		for _ in pairs(data.requested) do count = count + 1; end
		if not data.requested[from] and count >= 1000 then return send_error(origin, stanza, mkerr("wait", "resource-constraint")); end
		local is_new = not data.requested[from];
		data.requested[from] = { time = now() };
		space:save();
		joined("requested")();
		if is_new then space:tell_admins(from, { admin_member(space, from) }); end
		return;
	end
	space:add_member(from, {
		actor = from;
		valid = function () return may_join(space, from, el.attr.token); end;
		recorded = joined("member");
	}):next(nil, function (e) send_error(origin, stanza, e); end);
end

handlers["set:leave"] = function (space, origin, stanza, _, from)
	local data = space.data;
	if data.members[from] then
		return space:end_membership(from, from, nil, function () reply_with(origin, stanza); end);
	elseif data.invited[from] or data.requested[from] then
		data.invited[from], data.requested[from] = nil, nil;
		space:save();
		reply_with(origin, stanza);
		return space:tell_admins(from, { admin_member(space, from) });
	end
	return send_error(origin, stanza, not_found());
end

local account_requests = { ["set:accept"] = true, ["set:join"] = true, ["set:leave"] = true };

handlers["get:preview"] = function (space, origin, stanza, el, from)
	if not may_join(space, from, el.attr.token) then return send_error(origin, stanza, not_found()); end
	local open = 0;
	for _, channel in pairs(space.data.channels) do
		if not channel.private then open = open + 1; end
	end
	reply_with(origin, stanza, add_info(st.stanza("preview", {
		xmlns = xmlns_groups, type = space.data.policy.type, members = int(space:count()), channels = int(open), approval = space.data.policy.approval;
	}), space.data));
end

-- A private channel as this account may see it
local function private_element(space, id, from)
	return space:channel_element("channel", id, {
		full = true, version = true, numbers = space.data.channels[id].accounts[from] ~= nil, banned = space:may(from, "admin");
	});
end

handlers["get:state"] = function (space, origin, stanza, el, from)
	local data = space.data;
	local state = st.stanza("state", { xmlns = xmlns_groups, version = int(data.version), seq = int(data.seq) });
	local since = tonumber(el.attr.since);
	local changes;
	if since and since >= data.version then
		changes = {};
	elseif since and since >= data.members[from].since and data.version - since <= 500 then
		changes = {};
		local start = space.log:find_entry(since);
		local iter = start and log_store:find(space.log.key, { after = start, limit = 501 });
		if not iter then changes = nil; end
		for _, message in iter or function () end do
			local entry = message:get_child("entry", xmlns_groups);
			local change = entry and get_child(entry, "change");
			if change then
				change = st.clone(change);
				change.attr.xmlns = xmlns_groups;
				change.attr.version, change.attr.actor = entry.attr.version, entry.attr.actor;
				changes[#changes+1] = change;
			end
		end
	end

	local set = rsm.get(el);
	local after = set and set.after;
	local more;
	if changes then
		state.attr.since = int(since);
		for _, change in ipairs(changes) do state:add_child(change); end
	elseif not after then
		add_info(state, data):add_child(policy_element(data.policy));
	end
	if not after then
		if data.link and space:may(from, "admin") then state:tag("link", { token = data.link }):up(); end
		-- Private channels are always given in full, their changes are in other logs
		for _, id in ipairs(sorted_keys(data.channels)) do
			if data.channels[id].private then
				if space:knows(from, id) then state:add_child(private_element(space, id, from)); end
			elseif not changes then
				state:add_child(space:channel_element("channel", id, { full = true }));
			end
		end
	end
	if not changes then
		local list = space.log:accounts();
		local count, first, last = 0, nil, nil;
		for _, jid in ipairs(list) do
			if not after or jid > after then
				if set and set.max and count >= set.max then more = true; break; end
				local member = data.members[jid];
				state:tag("member", { jid = jid, role = member.role, since = int(member.since) }):up();
				first, last, count = first or jid, jid, count + 1;
			end
		end
		if set then set = rsm.generate({ first = first, last = last, count = #list }); end
	end
	if space:may(from, "admin") and not more then
		for _, kind in ipairs { "invited", "requested", "banned" } do
			for jid in pairs(data[kind]) do state:add_child(admin_member(space, jid)); end
		end
	end
	if set and not changes then state:add_child(set); end
	reply_with(origin, stanza, state);
end

channel_handlers["get:state"] = function (channel, origin, stanza, _, from)
	if not channel:data().private then return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "Send this to the space")); end
	reply_with(origin, stanza, st.stanza("state", { xmlns = xmlns_groups }):add_child(private_element(channel.space, channel.id, from)));
end

handlers["get:positions"] = function (space, origin, stanza)
	reply_with(origin, stanza, space.log:positions_element());
end

channel_handlers["get:positions"] = function (channel, origin, stanza, _, from)
	if not channel:data().private then return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "Send this to the space")); end
	if not channel:has(from) then return send_error(origin, stanza, not_found()); end
	reply_with(origin, stanza, channel.log:positions_element());
end

-- Changing the state (section 10) ---------------------------------------------------------

local change_types = {};
-- Each applies one change to the state and collects the effects in 'c', or returns an error

function change_types.details(space, el, from, c)
	if not space:may(from, "edit-info") then return forbidden(); end
	local text, err = parse_sealed(el, max_details);
	if not text then return err; end
	local data = space.data;
	local new = text ~= "" and text or nil;
	if data.details == new and not next(data.info) then return; end
	data.details, data.info = new, {}; -- nothing readable remains
	c.log[#c.log+1] = st.stanza("details", { xmlns = xmlns_groups }):text(text);
end

function change_types.picture(space, el, from, c)
	if not space:may(from, "edit-info") then return forbidden(); end
	local id = el.attr.id;
	if not id then
		c.picture = false;
		return;
	end
	local text, err = parse_sealed(el, max_picture);
	if not text then return err; end
	if #id ~= 32 or not id:match("^%x+$") or text == "" then return mkerr("modify", "bad-request", nil, nil, "Invalid picture"); end
	c.picture = { id = id, data = text };
end

function change_types.policy(space, el, from, c)
	if not space:may(from, "admin") then return forbidden(); end
	local changes, err = parse_policy(el);
	if not changes then return err; end
	local policy, changed = space.data.policy, nil;
	if changes.encryption == "none" and policy.encryption == "mls" then
		return mkerr("cancel", "not-allowed", nil, nil, "Encryption can't be turned off");
	end
	for name, value in pairs(changes) do
		if policy[name] ~= value then
			changed = changed or {};
			policy[name], changed[name] = value, true;
		end
	end
	if not changed then return; end
	c.log[#c.log+1] = policy_element(policy, changed);
	if changed.join and policy.join == "link" and not space.data.link then
		space.data.link, c.new_link = token(), true;
	end
	if changed["read-positions"] and policy["read-positions"] == "false" then c.clear_positions = true; end
end

function change_types.add(space, el, from, c)
	if not space:may(from, "add") then return forbidden(); end
	local jid = account_jid(el.attr.jid);
	local data = space.data;
	if not jid then return mkerr("modify", "jid-malformed"); end
	if data.members[jid] then return; end
	if data.banned[jid] then
		-- Ordinary members don't get to know about bans
		return space:may(from, "admin") and mkerr("cancel", "conflict", nil, nil, "The account is banned") or forbidden();
	end
	if data.requested[jid] and not space:may(from, "admin") then return forbidden(); end
	local pending = #c.invite;
	for _ in pairs(data.invited) do pending = pending + 1; end
	if space:count() + pending >= max_members then return mkerr("wait", "resource-constraint", nil, nil, "The space is full"); end
	if data.invited[jid] and data.invited[jid].time < now() - invite_lifetime then data.invited[jid] = nil; end
	if data.invited[jid] and data.invited[jid].offered then
		c.already[#c.already+1] = jid;
		return;
	end
	local limit = space.invites:get(from);
	if not limit then
		limit = throttle.create(invites_per_hour, 3600);
		space.invites:set(from, limit);
	end
	if not c.rehearsal and not limit:poll(1) then return mkerr("wait", "resource-constraint", nil, nil, "Too many invitations"); end
	data.requested[jid] = nil;
	data.invited[jid] = { id = new_id(), inviter = from, time = now() };
	c.invite[#c.invite+1] = jid;
	c.admin[#c.admin+1] = jid;
end

local function remove(space, jid, from, c, ban)
	if not space:may(from, "admin") then return forbidden(); end
	local data = space.data;
	local member = data.members[jid];
	if member then
		if member.role == "owner" or member.role == "admin" and not space:may(from, "owner") or jid == from then return forbidden(); end
		drop_member(space, jid, c);
		c.told[#c.told+1] = { jid, ban and "banned" or "removed" };
		if ban then c.admin[#c.admin+1] = jid; end
	elseif data.requested[jid] or data.invited[jid] then
		c.told[#c.told+1] = { jid, ban and "banned" or data.requested[jid] and "rejected" or "withdrawn" };
		data.requested[jid], data.invited[jid] = nil, nil;
		c.admin[#c.admin+1] = jid;
	elseif ban then
		c.admin[#c.admin+1] = jid;
	end
end

function change_types.remove(space, el, from, c)
	local jid = account_jid(el.attr.jid);
	if not jid then return mkerr("modify", "jid-malformed"); end
	return remove(space, jid, from, c);
end

function change_types.ban(space, el, from, c)
	local jid = account_jid(el.attr.jid);
	if not jid then return mkerr("modify", "jid-malformed"); end
	if space.data.banned[jid] then return not space:may(from, "admin") and forbidden() or nil; end
	local err = remove(space, jid, from, c, true);
	if not err then space.data.banned[jid] = true; end
	return err;
end

function change_types.unban(space, el, from, c)
	if not space:may(from, "admin") then return forbidden(); end
	local jid = account_jid(el.attr.jid);
	if not jid then return mkerr("modify", "jid-malformed"); end
	if not space.data.banned[jid] then return; end
	space.data.banned[jid] = nil;
	c.admin[#c.admin+1] = jid;
end

function change_types.role(space, el, from, c)
	if not space:may(from, "owner") then return forbidden(); end
	local jid, role = account_jid(el.attr.jid), el.attr.role;
	local member = space.data.members[jid or ""];
	if not rank[role or ""] then return mkerr("modify", "bad-request"); end
	if not member then return not_found(); end
	if member.role ~= role then set_role(space, jid, role, c); end
end

change_types["new-link"] = function (space, _, from, c)
	if not space:may(from, "admin") then return forbidden(); end
	space.data.link, c.new_link = token(), true;
end

-- Channels

local function not_private() return mkerr("cancel", "not-allowed", nil, nil, "Everybody can read an open channel"); end

change_types["new-channel"] = function (space, el, from, c)
	if not space:may(from, "create-channels") then return forbidden(); end
	local changes, err = parse_channel(el);
	if not changes then return err; end
	local private = changes.private == "true";
	if not private and changes.admit then return mkerr("modify", "bad-request"); end
	local accounts, seen = { from }, { [from] = true };
	for account in el:childtags("account") do
		if not private then return mkerr("modify", "bad-request", nil, nil, "An open channel is for everybody"); end
		local jid = account_jid(account.attr.jid);
		if not jid then return mkerr("modify", "jid-malformed"); end
		if not space.data.members[jid] then return not_found(); end
		if not seen[jid] then accounts[#accounts+1], seen[jid] = jid, true; end
	end
	c.wanted_id = el.attr.id;
	local _, create_err = make_channel(space, changes, accounts, c);
	return create_err;
end

-- The channel that a change is about, or an error that does not tell whether it exists.
-- By default, only admins can go on.
local function find_channel(space, id, from, everybody)
	if not id then return nil, mkerr("modify", "bad-request", nil, nil, "Missing channel"); end
	if not space:knows(from, id) then return nil, not_found(); end
	if not everybody and not space:may(from, "admin") then return nil, forbidden(); end
	return space.data.channels[id];
end

function change_types.channel(space, el, from, c)
	local id = el.attr.id;
	local channel, err = find_channel(space, id, from);
	if not channel then return err; end
	local changes;
	changes, err = parse_channel(el);
	if not changes then return err; end
	if get_child(el, "account") or changes.admit and not channel.private then return mkerr("modify", "bad-request"); end
	if changes.private and (changes.private == "true") ~= (channel.private == true) then
		return mkerr("cancel", "not-allowed", nil, nil, "A channel can't be opened or closed");
	end
	changes.private = nil;
	local attr = { id = id };
	local changed = false;
	local details = changes.details;
	changes.details = nil;
	for name, value in pairs(changes) do
		if channel[name] ~= value then channel[name], attr[name], changed = value, value, true; end
	end
	local element = simple("channel", attr);
	if details and (channel.details ~= (details ~= "" and details or nil) or channel.name or channel.topic or channel.category or channel.position) then
		channel.details, changed = details ~= "" and details or nil, true;
		for _, key in ipairs(readable_attributes) do channel[key] = nil; end
		element:text_tag("details", details, { xmlns = xmlns_groups });
	end
	if changed then table.insert(channel.private and entries_of(c, id) or c.log, element); end
end

change_types["delete-channel"] = function (space, el, from, c)
	local id = el.attr.id;
	local channel, err = find_channel(space, id, from);
	if not channel then return err; end
	if not channel.private then
		local others = false;
		for other, data in pairs(space.data.channels) do others = others or other ~= id and not data.private; end
		if not others then return mkerr("cancel", "not-allowed", nil, nil, "The last open channel can't be deleted"); end
	end
	delete_channel(space, id, c);
end

function change_types.admit(space, el, from, c)
	local id = el.attr.channel;
	local channel, err = find_channel(space, id, from, true);
	if not channel then return err; end
	local is_admin = space:may(from, "admin");
	if not channel.private then return is_admin and not_private() or forbidden(); end
	-- Whoever knows the channel is an admin or in the audience
	if not is_admin and channel.admit ~= "member" then return forbidden(); end
	local jid = account_jid(el.attr.jid);
	if not jid then return mkerr("modify", "jid-malformed"); end
	if channel.accounts[jid] then return; end
	if not space.data.members[jid] then return not_found(); end
	if channel.banned[jid] then
		return is_admin and mkerr("cancel", "conflict", nil, nil, "The account is banned from the channel") or forbidden();
	end
	let_in(space, id, jid, c);
end

function change_types.exclude(space, el, from, c)
	local id = el.attr.channel;
	local channel, err = find_channel(space, id, from, true);
	if not channel then return err; end
	local jid = account_jid(el.attr.jid);
	if not jid then return mkerr("modify", "jid-malformed"); end
	if jid ~= from and not space:may(from, "admin") then return forbidden(); end
	if not channel.private then return not_private(); end
	if not channel.accounts[jid] then return; end
	take_out(space, id, jid, c);
	c.told[#c.told+1] = { jid, "removed", id };
end

change_types["channel-ban"] = function (space, el, from, c)
	local id = el.attr.channel;
	local channel, err = find_channel(space, id, from);
	if not channel then return err; end
	local jid = account_jid(el.attr.jid);
	if not jid then return mkerr("modify", "jid-malformed"); end
	if not channel.private then return not_private(); end
	if channel.banned[jid] then return; end
	local member = space.data.members[jid];
	if not member then return not_found(); end
	if member.role == "owner" then return mkerr("cancel", "not-allowed", nil, nil, "Owners can't be banned"); end
	if member.role == "admin" and not space:may(from, "owner") then return forbidden(); end
	channel.banned[jid], c.bans[id] = true, true;
	if channel.accounts[jid] then
		c.told[#c.told+1] = { jid, "banned", id };
		take_out(space, id, jid, c);
	end
end

change_types["channel-unban"] = function (space, el, from, c)
	local id = el.attr.channel;
	local channel, err = find_channel(space, id, from);
	if not channel then return err; end
	local jid = account_jid(el.attr.jid);
	if not jid then return mkerr("modify", "jid-malformed"); end
	if not channel.private or not channel.banned[jid] then return; end
	local member = space.data.members[jid];
	if member and member.role == "admin" and not space:may(from, "owner") then return forbidden(); end
	channel.banned[jid], c.bans[id] = nil, true;
end

local function posting(block)
	return function (space, el, from, c)
		local id = el.attr.channel;
		local channel, err = find_channel(space, id, from);
		if not channel then return err; end
		local jid = account_jid(el.attr.jid);
		if not jid then return mkerr("modify", "jid-malformed"); end
		local member = space.data.members[jid];
		if not member or channel.private and not channel.accounts[jid] then return not_found(); end
		if block and rank[member.role] >= rank.admin then return mkerr("cancel", "not-allowed", nil, nil, "Admins can't be blocked"); end
		if channel.blocked[jid] == block then return; end
		channel.blocked[jid] = block;
		table.insert(channel.private and entries_of(c, id) or c.log, simple(block and "block-posting" or "allow-posting", { channel = id, jid = jid }));
	end;
end
change_types["block-posting"] = posting(true);
change_types["allow-posting"] = posting(nil);

-- Applies all changes, or none. Returns the effects, and the state from before.
local function apply_changes(space, el, from, rehearsal)
	local before = space.data;
	space.data = copy_table(before);
	local c = new_effects();
	c.rehearsal = rehearsal;
	local ok, err = pcall(function ()
		for _, child in ipairs(el.tags) do
			local apply = change_types[child.name];
			if not apply or child.attr.xmlns ~= xmlns_groups then return mkerr("modify", "bad-request", nil, nil, "Unknown change"); end
			local e = apply(space, child, from, c);
			if e then return e; end
		end
		-- What counts is the result of the whole request
		if space.data.policy.type == "groupchat" then
			local count = 0;
			for _ in pairs(space.data.channels) do count = count + 1; end
			if count > 1 then return mkerr("cancel", "not-allowed", nil, nil, "A group chat has one channel"); end
		end
	end);
	if not ok or err or rehearsal then space.data = before; end
	if not ok or err then return nil, err; end
	return c;
end

local function carry_out_changes(space, origin, stanza, el, from)
	local c, err = apply_changes(space, el, from);
	if not c then return send_error(origin, stanza, err); end
	if c.picture ~= nil then
		local ok, store_err = picture_store:set(space.localpart, c.picture or nil);
		if not ok then error("Could not store the picture of "..space.jid..": "..tostring(store_err)); end
	end
	local send = space:record(from, c);
	space:update_index();
	local version = space.data.version;
	local channels = space:result_channels(c);

	local function finish(statuses)
		local changed = st.stanza("changed", { xmlns = xmlns_groups, version = int(version) });
		for _, channel in ipairs(channels) do changed:add_child(channel); end
		for _, jid in ipairs(c.already) do changed:tag("member", { jid = jid, status = "invited" }):up(); end
		for _, jid in ipairs(c.invite) do
			changed:tag("member", { jid = jid, status = statuses[jid] == "failed" and "failed" or "invited" }):up();
		end
		reply_with(origin, stanza, changed);
	end
	if #c.invite == 0 then finish({}); end
	send();
	if #c.invite > 0 then space:invite(c.invite, finish); end
end

handlers["set:change"] = function (space, origin, stanza, el, from)
	if #el.tags == 0 then return send_error(origin, stanza, mkerr("modify", "bad-request")); end
	if get_child(el, "delete") then
		if #el.tags > 1 then return send_error(origin, stanza, mkerr("modify", "bad-request")); end
		if not space:may(from, "owner") then return send_error(origin, stanza, forbidden()); end
		reply_with(origin, stanza, st.stanza("changed", { xmlns = xmlns_groups, version = int(space.data.version) }));
		return space:destroy(from);
	end

	-- Whoever is admitted needs KeyPackages first, because the proposals go into the same entry.
	-- They are only claimed if the request is going to work.
	if space:encrypted() and get_child(el, "admit") then
		local c, err = apply_changes(space, el, from, true);
		if not c then return send_error(origin, stanza, err); end
		local claims = {};
		for id, accounts in pairs(c.admitted) do
			local log = space.data.channels[id] and space:log_of(id);
			for jid in pairs(log and log.mls:exists() and accounts or {}) do claims[#claims+1] = log.mls:refresh(jid); end
		end
		if #claims > 0 then
			return promise.all_settled(claims):next(function ()
				if space.deleted or not space.data.members[from] then return promise.reject(not_found()); end
				carry_out_changes(space, origin, stanza, el, from);
			end):next(nil, function (e) send_error(origin, stanza, e); end);
		end
	end
	carry_out_changes(space, origin, stanza, el, from);
end

-- MLS ---------------------------------------------------------------------------------------------

local function handle_mls(log, origin, stanza, el, from)
	local space = log.space;
	if not space:encrypted() then
		return send_error(origin, stanza, mkerr("cancel", "not-allowed", nil, nil, "This space is not encrypted"));
	elseif el.name == "reset" and not space:may(from, "admin") then
		return send_error(origin, stanza, forbidden());
	end
	return log.mls:handle_request(origin, stanza, nil);
end

-- Comes once, for all MLS groups that the account is in
local function handle_devices_changed(space, origin, stanza, from)
	if jid_resource(stanza.attr.from) then return send_error(origin, stanza, forbidden()); end
	reply_with(origin, stanza);
	if space:encrypted() then
		space:each_log(function (log) log.mls:devices_changed(from); end, from);
	end
	return true;
end

-- Archive -------------------------------------------------------------------------------------------

local query_form = dataform {
	{ name = "FORM_TYPE", type = "hidden", value = xmlns_mam };
	{ name = "start", type = "text-single", datatype = "xs:dateTime" };
	{ name = "end", type = "text-single", datatype = "xs:dateTime" };
	{ name = "first", var = "{"..xmlns_groups.."}first-seq", type = "text-single" };
	{ name = "last", var = "{"..xmlns_groups.."}last-seq", type = "text-single" };
};

local function handle_archive(log, origin, stanza, el, from)
	if stanza.attr.type == "get" then return reply_with(origin, stanza, st.stanza("query", { xmlns = xmlns_mam }):add_child(query_form:form())); end
	local form = el:get_child("x", "jabber:x:data");
	local fields, field_errors = {}, nil;
	if form then fields, field_errors = query_form:data(form); end
	if field_errors then return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, select(2, next(field_errors)))); end
	local first, last = tonumber(fields.first), tonumber(fields.last);
	local space = log.space;
	local set = rsm.get(el) or {};
	local max = math.min(set.max or 50, max_page);
	local since = math.max(log:audience()[from].since, first or 1);

	local query = {
		start = fields.start, ["end"] = fields["end"], limit = max + 1;
		after = set.after, before = type(set.before) == "string" and set.before or nil, reverse = set.before and true or false;
	};
	if not query.after and not query.reverse then
		-- Start right behind the entry before the first one
		if since > 1 then query.after = log:find_entry(since - 1); end
	elseif query.reverse and since > 1 then
		query.after = query.after or log:find_entry(since - 1);
	end
	local iter = log_store:find(log.key, query);
	if not iter then return send_error(origin, stanza, not_found()); end
	local results, more = {}, false;
	for id, message, when, with in iter do
		local seq = tonumber(with) or 0;
		if last and seq > last then
			if not query.reverse then break; end
		elseif seq >= since then
			if #results == max then more = true; break; end
			results[#results+1] = { id, message, when };
		end
	end
	local from_index, to_index, step = 1, #results, 1;
	if query.reverse then from_index, to_index, step = #results, 1, -1; end
	for i = from_index, to_index, step do
		local id, message, when = results[i][1], results[i][2], results[i][3];
		local address = jid_resource(message.attr.from);
		if address and not space.data.channels[address] then message = emptied(log, message); end -- see erase_channel
		message = log:with_id(message, id);
		message.attr.xmlns = "jabber:client";
		origin.send(st.message({ from = log.jid, to = stanza.attr.from })
			:tag("result", { xmlns = xmlns_mam, queryid = el.attr.queryid, id = id })
				:tag("forwarded", { xmlns = "urn:xmpp:forward:0" })
					:tag("delay", { xmlns = "urn:xmpp:delay", stamp = datetime.datetime(when) }):up()
					:add_child(message));
	end
	local a, b = results[from_index], results[to_index];
	reply_with(origin, stanza, st.stanza("fin", { xmlns = xmlns_mam, complete = not more and "true" or nil })
		:add_child(rsm.generate { first = a and a[1], last = b and b[1] }));
	return true;
end

-- Moderation (XEP-0425) --------------------------------------------------------------------------------

local function has_content(message)
	return message:get_child("encrypted", xmlns_mls) or message:get_child("body");
end

local function handle_moderation(channel, origin, stanza, el, from)
	if not channel.space:may(from, "admin") then return send_error(origin, stanza, forbidden()); end
	local id, log = el.attr.id, channel.log;
	if not id or not el:get_child("retract", xmlns_retract) then return send_error(origin, stanza, mkerr("modify", "bad-request")); end
	-- A message that we don't know any more is deleted by those who have it
	local message = log_store:get(log.key, id);
	if message then
		if message.attr.from ~= channel.jid or not has_content(message) then return send_error(origin, stanza, not_found()); end
		if not log:erase(id, message) then return send_error(origin, stanza, mkerr("wait", "internal-server-error")); end
	end
	local retract = st.stanza("retract", { xmlns = xmlns_retract, id = id })
		:tag("moderated", { xmlns = xmlns_moderate, by = from }):up();
	reply_with(origin, stanza);
	channel:post(nil, { actor = from }, { retract });
	return true;
end

-- Dispatcher ---------------------------------------------------------------------------------------------

local function reply_disco(space, origin, stanza, name)
	local query = st.stanza("query", { xmlns = xmlns_disco_info })
		:tag("identity", { category = "conference", type = "group", name = name }):up();
	for _, var in ipairs { xmlns_disco_info, xmlns_groups, xmlns_groups.."#encrypted-info", xmlns_receipts, xmlns_mls, xmlns_mam, xmlns_sid, xmlns_moderate } do
		query:tag("feature", { var = var }):up();
	end
	module:fire_event("space-disco-info", { space = space, reply = query });
	return reply_with(origin, stanza, query);
end

local function clear_trouble(space, jid)
	if space.data.trouble[jid] then
		space.data.trouble[jid] = nil;
		space:save();
	end
end

local function parse_request(stanza)
	local iq_type, el = stanza.attr.type, stanza.tags[1];
	if iq_type ~= "get" and iq_type ~= "set" or not el then return; end
	return el, iq_type..":"..el.name, el.attr.xmlns;
end

local function wrong_address(text) return mkerr("modify", "bad-request", nil, nil, text); end

-- To a space
module:hook("iq/bare", ds.guard(function (event)
	local origin, stanza = event.origin, event.stanza;
	local el, name, xmlns = parse_request(stanza);
	if not el then return; end
	local from = jid_bare(stanza.attr.from);
	local space = get_space((jid_split(stanza.attr.to)));

	-- Outsiders can't tell whether a space exists
	if not space then return send_error(origin, stanza, not_found()); end
	local data = space.data;
	if name == "get:query" and xmlns == xmlns_disco_info then
		if not (data.members[from] or data.invited[from] or data.policy.join == "open") then return send_error(origin, stanza, not_found()); end
		return reply_disco(space, origin, stanza, data.info.name);
	elseif xmlns == xmlns_groups and account_requests[name] then
		if jid_resource(stanza.attr.from) then return send_error(origin, stanza, forbidden("Send this to your own account")); end
		handlers[name](space, origin, stanza, el, from);
		return true;
	elseif xmlns == xmlns_groups and name == "get:preview" then
		handlers[name](space, origin, stanza, el, from);
		return true;
	elseif xmlns == xmlns_groups and name == "get:picture" then
		-- Whoever knows the ID can fetch it: it is encrypted
		local picture = picture_store:get(space.localpart);
		if not picture or picture.id ~= el.attr.id then return send_error(origin, stanza, not_found()); end
		reply_with(origin, stanza, st.stanza("picture", { xmlns = xmlns_groups, id = picture.id }):text(picture.data));
		return true;
	end
	if not data.members[from] then return send_error(origin, stanza, not_found()); end
	clear_trouble(space, from);

	if (xmlns == xmlns_groups and name ~= "get:positions" or xmlns == xmlns_receipts) and handlers[name] then
		handlers[name](space, origin, stanza, el, from);
		return true;
	elseif xmlns == xmlns_mls and name == "set:devices-changed" then
		return handle_devices_changed(space, origin, stanza, from);
	elseif xmlns == xmlns_mls then
		return handle_mls(space.log, origin, stanza, el, from);
	elseif xmlns == xmlns_mam and el.name == "query" then
		return handle_archive(space.log, origin, stanza, el, from);
	elseif xmlns == xmlns_groups and channel_handlers[name] or xmlns == xmlns_moderate and name == "set:moderate" then
		return send_error(origin, stanza, wrong_address("Send this to a channel"));
	end
	return send_error(origin, stanza, mkerr("cancel", "feature-not-implemented"));
end), 1);

-- To a channel
module:hook("iq/full", ds.guard(function (event)
	local origin, stanza = event.origin, event.stanza;
	local el, name, xmlns = parse_request(stanza);
	if not el then return; end
	local from = jid_bare(stanza.attr.from);
	local localpart, _, id = jid_split(stanza.attr.to);
	local space = get_space(localpart);
	-- Comes before everything else, so that nobody can tell that there is a private channel
	if not space or not space:knows(from, id) then return send_error(origin, stanza, not_found()); end
	clear_trouble(space, from);
	local channel = space:channel(id);
	local private = channel:data().private;

	if name == "get:query" and xmlns == xmlns_disco_info then
		return reply_disco(space, origin, stanza, channel:data().name);
	elseif xmlns == xmlns_groups and name ~= "get:positions" or xmlns == xmlns_receipts then
		if not channel_handlers[name] then return send_error(origin, stanza, wrong_address("Send this to the space")); end
		channel_handlers[name](channel, origin, stanza, el, from);
		return true;
	end
	-- An admin can know the channel without being in its audience
	if not channel:has(from) then return send_error(origin, stanza, not_found()); end
	if xmlns == xmlns_mls or xmlns == xmlns_mam and el.name == "query" then
		if not private or el.name == "devices-changed" then return send_error(origin, stanza, wrong_address("Send this to the space")); end
		return (xmlns == xmlns_mls and handle_mls or handle_archive)(channel.log, origin, stanza, el, from);
	elseif xmlns == xmlns_moderate and name == "set:moderate" then
		return handle_moderation(channel, origin, stanza, el, from);
	elseif xmlns and module:fire_event("channel-iq/"..xmlns, {
		space = space, channel = channel, origin = origin, stanza = stanza, element = el, from = from;
	}) then
		return true;
	end
	return send_error(origin, stanza, mkerr("cancel", "feature-not-implemented"));
end), 1);

module:hook("iq-set/host/"..xmlns_groups..":create", ds.guard(function (event)
	return handle_create(event.origin, event.stanza, event.stanza.tags[1]);
end));

module:hook("host-disco-items", function (event)
	for localpart in pairs(open_spaces:get("open") or {}) do
		local space = get_space(localpart);
		if space then event.reply:tag("item", { jid = space.jid, name = space.data.info.name }):up(); end
	end
end);

-- MUC clients that try to join
local function refuse_presence(event)
	if event.stanza.attr.type == nil then
		event.origin.send(st.error_reply(event.stanza, "cancel", "service-unavailable", "This is not a MUC room"));
	end
	return true;
end
module:hook("presence/full", refuse_presence);
module:hook("presence/bare", refuse_presence);

-- Messages (section 11.2) -------------------------------------------------------------------------------------

-- Errors that come back from the members' servers
local function handle_bounce(stanza)
	local space = get_space((jid_split(stanza.attr.to)));
	local jid = jid_bare(stanza.attr.from);
	if not space or not space.data.members[jid] then return; end
	local _, condition = stanza:get_error();
	local kind = (condition == "item-not-found" or condition == "gone") and "gone"
		or (condition == "remote-server-not-found" or condition == "remote-server-timeout") and "unreachable" or nil;
	if not kind then return; end
	local trouble = space.data.trouble[jid];
	if not trouble or trouble.kind ~= kind then
		space.data.trouble[jid] = { since = now(), kind = kind };
		space:save();
	elseif kind == "gone" and trouble.since < now() - gone_after then
		module:log("info", "Removing %s from %s, the account does not exist any more", jid, space.jid);
		space:end_membership(jid, nil);
	end
end

-- Numbers that members' servers report: how far they have stored a log, and how far it has
-- reached a device. 'log' is nil if there is none for this sender.
local function handle_numbers(origin, stanza, log)
	local stored = stanza:get_child("stored", xmlns_groups);
	local delivered = stanza:get_child("delivered", xmlns_receipts);
	if not stored and not delivered then return false; end
	local from = stanza.attr.from;
	if jid_resource(from) or not log or not log:has(from) then
		if delivered then send_error(origin, stanza, forbidden()); end
		return true;
	end
	local seq = tonumber((stored or delivered).attr.seq);
	if not seq or seq % 1 ~= 0 or seq < 1 then return true; end
	if stored then
		log:stored(from, seq);
	elseif log.space.data.policy["read-positions"] ~= "true" then
		send_error(origin, stanza, mkerr("cancel", "not-allowed"));
	else
		local missing = {};
		for range in delivered:childtags("missing") do
			local first, last = tonumber(range.attr.first), tonumber(range.attr.last);
			if first and last and first % 1 == 0 and last % 1 == 0 and first >= 1 and first <= last and last <= seq and #missing < 10 then
				missing[#missing+1] = { first, last };
			end
		end
		log:report(from, seq, #missing > 0 and missing or nil);
	end
	return true;
end

module:hook("message/bare", function (event)
	local origin, stanza = event.origin, event.stanza;
	if stanza.attr.type == "error" then
		handle_bounce(stanza);
		return true;
	end
	local space = get_space((jid_split(stanza.attr.to)));
	if handle_numbers(origin, stanza, space and space.log) then return true; end
	if not space or not space.data.members[jid_bare(stanza.attr.from)] then return send_error(origin, stanza, not_found()); end
	return send_error(origin, stanza, wrong_address("Send messages to a channel"));
end, 1);

local not_in_messages = { proposals = true, commit = true, welcome = true, reset = true };

module:hook("message/full", ds.guard(function (event)
	local origin, stanza = event.origin, event.stanza;
	if stanza.attr.type == "error" then
		handle_bounce(stanza);
		return true;
	end
	local from = jid_bare(stanza.attr.from);
	local localpart, _, channel_id = jid_split(stanza.attr.to);
	local space = get_space(localpart);
	local channel = space and space:channel(channel_id);
	-- The log of a private channel has its address
	if handle_numbers(origin, stanza, channel and channel:data().private and channel.log or nil) then return true; end
	-- The same whether the space or channel does not exist or is just not for this account
	if not channel or not channel:has(from) then return send_error(origin, stanza, not_found()); end
	clear_trouble(space, from);
	if stanza.attr.type ~= "groupchat" then return send_error(origin, stanza, mkerr("modify", "bad-request")); end

	local limit = space.messages:get(from);
	if not limit then
		limit = throttle.create(messages_per_minute, 60);
		space.messages:set(from, limit);
	end
	if not limit:poll(1) then return send_error(origin, stanza, mkerr("wait", "resource-constraint")); end

	for _, child in ipairs(stanza.tags) do
		if child.attr.xmlns == xmlns_mls and not_in_messages[child.name] then
			return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "Has to be sent as an iq"));
		end
	end
	-- Reports about what has been read, for single accounts (section 13.2). Also from those who are blocked.
	local only_for = stanza:get_child("only-for", xmlns_groups);
	if not only_for and not channel:may_send(from) then return send_error(origin, stanza, forbidden("You can't send messages in this channel")); end
	local id = stanza.attr.id;
	if not id or id == "" or #id > 200 then return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "Missing id")); end

	local log = channel.log;
	local ephemeral = stanza:get_child("no-store", xmlns_hints) ~= nil;
	local known = log:recall(channel.jid, from, id);
	if known and not ephemeral and not only_for then
		local key, message = log:find_entry(known.seq);
		if key then log:deliver(log:with_id(message, key), { from }); end
		return true;
	end

	if space:encrypted() then
		if not stanza:get_child("encrypted", xmlns_mls) or stanza:get_child("body")
		or stanza:get_child("subject") or stanza:get_child("thread") or stanza:get_child("read", xmlns_groups) then
			return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "This space is encrypted"));
		end
		local e = log.mls:refuse_message(stanza);
		if e then return send_error(origin, stanza, e); end
	end

	local children = {};
	for _, child in ipairs(stanza.tags) do
		local forged = child.name == "entry" and child.attr.xmlns == xmlns_groups
			or child.name == "stanza-id" and child.attr.xmlns == xmlns_sid and child.attr.by == log.jid
			or child.name == "retract" and child.attr.xmlns == xmlns_retract and child:get_child("moderated", xmlns_moderate)
			or child.name == "only-for" and child.attr.xmlns == xmlns_groups;
		if not forged then
			child = st.clone(child);
			children[#children+1] = child;
		end
	end
	if only_for then
		local named, seen = {}, {};
		for account in only_for:childtags("account") do
			local jid = account.attr.jid;
			if jid and not seen[jid] then
				seen[jid] = true;
				if channel:has(jid) then named[#named+1] = jid; end
			end
		end
		if not next(seen) or #tostring(stanza) > 4096 then return send_error(origin, stanza, mkerr("modify", "bad-request")); end
		if space.data.policy["read-positions"] ~= "true" or #log:accounts() > 50 then return send_error(origin, stanza, mkerr("cancel", "not-allowed")); end
		local message = channel:message(id, { actor = from, stamp = datetime.datetime(), after = int(log:state().seq) });
		for _, child in ipairs(children) do message:add_child(child); end
		-- Without the names, so that nobody learns who else was named
		channel:deliver(message:tag("only-for", { xmlns = xmlns_groups }):up(), named);
	elseif ephemeral then
		local message = channel:message(id, { actor = from, stamp = datetime.datetime(), after = int(log:state().seq) });
		for _, child in ipairs(children) do message:add_child(child); end
		channel:deliver(message);
	else
		local expire = channel:data().expire;
		if expire == "0" then expire = nil; end
		local state = log:state();
		if expire and not state.expiring_since then
			state.expiring_since = now();
			space:save();
		end
		local seq = channel:post(id, { actor = from, expire = expire }, children);
		log:remember(channel.jid, from, id, seq, now());
	end
	return true;
end), 1);

-- Maintenance -------------------------------------------------------------------------------------------------------

local function each_space(callback)
	local list = {};
	for localpart in states:users() do list[#list+1] = localpart; end
	for _, localpart in ipairs(list) do
		local space = get_space(localpart);
		if space then
			local ok, err = pcall(callback, space);
			if not ok then module:log("error", "Maintenance of %s: %s", space.jid, err); end
		end
	end
end

-- Messages say themselves when they expire, the channel's settings may have changed since
local function delete_expired(log)
	local state = log:state();
	if not state.expiring_since then return; end
	local found, since = {}, nil;
	for id, message, when in log_store:find(log.key, { start = state.expiring_since - 1 }) or function () end do
		local expire = has_content(message) and tonumber(message:get_child("entry", xmlns_groups).attr.expire);
		if expire and when + expire <= now() then
			found[#found+1] = { id, message };
		elseif expire then
			since = since or when;
		end
	end
	for _, item in ipairs(found) do log:erase(item[1], item[2]); end
	if state.expiring_since ~= since then
		state.expiring_since = since;
		log.space:save();
	end
end

module:hourly("Maintain spaces", function ()
	each_space(function (space)
		local data = space.data;
		local again, expired = {}, {};
		for jid, invite in pairs(data.invited) do
			if invite.time < now() - invite_lifetime then
				expired[#expired+1] = jid;
			elseif not invite.offered then
				again[#again+1] = jid;
			end
		end
		for _, jid in ipairs(expired) do data.invited[jid] = nil; end
		if #expired > 0 then
			space:save();
			local elements = {};
			for i, jid in ipairs(expired) do elements[i] = admin_member(space, jid); end
			space:tell_admins(nil, elements);
		end
		if #again > 0 then space:invite(again, function () end); end

		local untold = {};
		for key, item in pairs(data.unconfirmed) do
			if item.time < now() - max_unreachable then data.unconfirmed[key] = nil; else untold[#untold+1] = item; end
		end
		for _, item in ipairs(untold) do space:tell_removed(item); end

		space:each_log(function (log)
			for key, known in pairs(log.recent) do
				if known.time < now() - 86400 then log.recent[key] = nil; end
			end
			delete_expired(log);
			log:prune();
		end);
	end);
end);

module:daily("Remove unreachable accounts from MLS groups", function ()
	each_space(function (space)
		space:each_log(function (log)
			local mls = log.mls;
			if not mls:exists() then return; end
			mls:expire();
			local changed;
			for jid, trouble in pairs(space.data.trouble) do
				local known = mls.data.roster and mls.data.roster[jid];
				if trouble.kind == "unreachable" and trouble.since < now() - max_unreachable and known and next(known.devices) then
					known.devices, changed = {}, true;
				end
			end
			if changed then mls:sync_and_emit(); end
		end);
	end);
end);
