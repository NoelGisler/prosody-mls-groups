-- Account-Based Group Chat (urn:xmpp:groups:0), group service
--
--   Component "groups.example.org" "group_service"
--
-- Hosts the groups: members, roles and policy, the log, and the Delivery
-- Service for their MLS groups.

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
local xmlns_groups = "urn:xmpp:groups:0";
local xmlns_mam = "urn:xmpp:mam:2";
local xmlns_hints = "urn:xmpp:hints";
local xmlns_sid = "urn:xmpp:sid:0";
local xmlns_retract = "urn:xmpp:message-retract:1";
local xmlns_moderate = "urn:xmpp:message-moderate:1";
local xmlns_disco_info = "http://jabber.org/protocol/disco#info";

local ds = module:require "mod_mls/mls_ds";
local mkerr, send_error, xmlns_mls = ds.error, ds.send_error, ds.xmlns;

module:depends("disco");
ds.serve_blobs();
module:add_identity("conference", "group", module:get_option_string("name", "Groups"));
module:add_feature(xmlns_groups);
module:add_feature(xmlns_mls);

-- Restricting it to 'true' leaves only the admins from the configuration
local max_members = module:get_option_number("group_service_max_members", 1000);
local restrict_creation = module:get_option("group_service_restrict_creation", "local"); -- "local", true (admins) or false
local invites_per_hour = module:get_option_number("group_service_invites_per_hour", 100);
local messages_per_minute = module:get_option_number("group_service_messages_per_minute", 120);
local invite_lifetime = module:get_option_number("group_service_invite_days", 14) * 86400;
local offer_wait = module:get_option_number("group_service_offer_wait", 10);
local position_interval = module:get_option_number("group_service_position_interval", 3);
local max_unreachable = 30 * 86400;
local gone_after = 86400;
local max_page = 100;

local states = module:open_store("groups");
local log_store = module:open_store("group_log", "archive");
local position_store = module:open_store("group_positions");
local open_groups = module:open_store("group_index"); -- "open" -> { [localpart] = true }

local rank = { member = 1, admin = 2, owner = 3 };
local default_policy = {
	send = "member", ["edit-info"] = "member", add = "member", join = "invite", approval = "false";
	encryption = "mls", ["read-positions"] = "true", expire = "0";
};
local policy_order = { "send", "edit-info", "add", "join", "approval", "encryption", "read-positions", "expire" };
local policy_values = {
	send = { member = true, admin = true }, ["edit-info"] = { member = true, admin = true }, add = { member = true, admin = true };
	join = { invite = true, link = true, open = true }, encryption = { mls = true, none = true };
};

local function get_child(el, name)
	for _, child in ipairs(el.tags) do
		if child.name == name and (child.attr.xmlns == nil or child.attr.xmlns == xmlns_groups) then return child; end
	end
end

local function int(n) return ("%d"):format(n); end
local function token() return (base64.encode(random_bytes(18)):gsub("[+/]", { ["+"] = "-", ["/"] = "_" })); end

local function request(from, to, child)
	return ds.send_iq(st.iq({ type = "set", from = from, to = to, id = new_id() }):add_child(child), 60);
end

local function reason(e) return type(e) == "table" and e.condition or tostring(e); end

-- Groups --------------------------------------------------------------------------

-- data: { info, policy, members = { [jid] = { role, since, joined, name } },
--   invited = { [jid] = { id, inviter, time, offered, name } }, requested = { [jid] = { time, name } },
--   banned = { [jid] = true }, link, version, seq, expiring_since (time of the first message that expires),
--   trouble = { [jid] = { since, kind } }, mls }
local group_methods = {};
local group_mt = { __index = group_methods };
local loaded = cache.new(module:get_option_number("group_service_cache_size", 1000));

local function init_group(localpart, data)
	local group = setmetatable({
		localpart = localpart, jid = localpart.."@"..host, data = data;
		messages = cache.new(200), invites = cache.new(200), dirty = {};
	}, group_mt);
	group.mls = ds.new {
		key = localpart, jid = group.jid, kind = "group", data = data.mls;
		accounts = function () return group:member_list(); end;
		addresses = function () return { group.jid }; end;
		save_state = function (mls)
			data.mls = mls;
			group:save();
		end;
		emit = function (build, accounts, kind, actor)
			if accounts then -- outside of the log, only for those concerned
				local message = group:message(new_id(), {});
				for _, child in ipairs { build() } do message:add_child(child); end
				group:deliver(message:tag("store", { xmlns = xmlns_hints }):up(), accounts);
			else
				group:log(nil, { actor = actor }, { build() });
				group:changed(kind);
			end
		end;
	};
	data.mls = group.mls.data;
	return group;
end

local function get_group(localpart)
	if not localpart then return nil; end
	local group = loaded:get(localpart);
	if group then return group; end
	local data = states:get(localpart);
	if not data then return nil; end
	group = init_group(localpart, data);
	-- The state is not stored for every message, the log knows the last number
	local last = log_store:find(localpart, { limit = 1, reverse = true });
	for _, _, _, with in last or function () end do
		if tonumber(with) and tonumber(with) > data.seq then data.seq = tonumber(with); end
	end
	-- Messages that could still be repeated
	group.recent = {};
	for _, message, when in log_store:find(localpart, { start = now() - 86400 }) or function () end do
		local entry = message:get_child("entry", xmlns_groups);
		if entry and entry.attr.actor and not entry.attr.version then
			group.recent[entry.attr.actor.." "..message.attr.id] = { seq = tonumber(entry.attr.seq), time = when };
		end
	end
	loaded:set(localpart, group);
	return group;
end

function group_methods:save()
	local ok, err = states:set(self.localpart, self.data);
	if not ok then error("Could not store group "..self.jid..": "..tostring(err)); end
end

function group_methods:member_list()
	local list = {};
	for jid in pairs(self.data.members) do list[#list+1] = jid; end
	table.sort(list);
	return list;
end

function group_methods:admins()
	local list = {};
	for jid, member in pairs(self.data.members) do
		if rank[member.role] >= rank.admin then list[#list+1] = jid; end
	end
	return list;
end

-- For other modules on this host, such as mod_group_calls. Fired after everything about the
-- change was sent: members, roles, policy or MLS devices differ, or the group is deleted.
function group_methods:changed(kind)
	module:fire_event("group-changed", { group = self, kind = kind });
end

function get_group_by_localpart(localpart) return get_group(localpart); end -- luacheck: ignore 131

function group_methods:encrypted() return self.data.policy.encryption == "mls"; end

-- Whether the account has a right, which is a role or the name of a policy
function group_methods:may(jid, right)
	local member = self.data.members[jid];
	if not member then return false; end
	return rank[member.role] >= (rank[right] or rank[self.data.policy[right]]);
end

-- The log ----------------------------------------------------------------------------

function group_methods:message(id, attr)
	attr.xmlns = xmlns_groups;
	return st.message({ type = "groupchat", id = id, from = self.jid }):tag("entry", attr):up();
end

function group_methods:deliver(message, accounts)
	for _, jid in ipairs(accounts or self:member_list()) do
		local copy = st.clone(message);
		copy.attr.to = jid;
		module:send(copy);
	end
end

local function with_id(self, message, id)
	return st.clone(message):tag("stanza-id", { xmlns = xmlns_sid, by = self.jid, id = id }):up();
end

-- Gives everything in the log its number, stores it and returns the message to deliver
function group_methods:append(id, attr, children, change)
	local data = self.data;
	local seq = data.seq + 1;
	attr.seq, attr.stamp = int(seq), datetime.datetime();
	if change then attr.version = int(seq); end
	local message = self:message(id or "e"..int(seq), attr);
	if change then message.tags[1]:add_child(change); end
	for _, child in ipairs(children or {}) do message:add_child(child); end
	local key, err = log_store:append(self.localpart, nil, message, now(), int(seq));
	if not key and err == "quota-limit" then
		module:log("warn", "The log of %s has reached the limit of the storage, dropping the oldest entries", self.jid);
		log_store:delete(self.localpart, { truncate = 5000 });
		key, err = log_store:append(self.localpart, nil, message, now(), int(seq));
	end
	if not key then error("Could not store entry of "..self.jid..": "..tostring(err)); end
	data.seq = seq;
	if change then
		data.version = seq;
		self:save();
	end
	return with_id(self, message, key), seq;
end

function group_methods:log(id, attr, children, change)
	local message, seq = self:append(id, attr, children, change);
	self:deliver(message);
	return seq;
end

function group_methods:find_entry(seq)
	local iter = log_store:find(self.localpart, { with = int(seq), limit = 1 });
	if iter then return iter(); end
end

-- State as XML -------------------------------------------------------------------------

local function info_element(info)
	local el = st.stanza("info", { xmlns = xmlns_groups });
	if info.name then el:text_tag("name", info.name); end
	if info.description then el:text_tag("description", info.description); end
	if info.avatar then el:tag("avatar", info.avatar):up(); end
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
	elseif data.requested[jid] then return member_element(jid, { status = "requested", name = data.requested[jid].name });
	elseif data.invited[jid] then return member_element(jid, { status = "invited" });
	end
	return member_element(jid, { status = "none" });
end

-- Administrative data, for admins and owners only and without a number (section 9.1)
function group_methods:tell_admins(actor, elements)
	if #elements == 0 then return; end
	local message = self:message(new_id(), { actor = actor, stamp = datetime.datetime() });
	local change = st.stanza("change", { xmlns = xmlns_groups });
	for _, el in ipairs(elements) do change:add_child(el); end
	message.tags[1]:add_child(change);
	message:tag("no-store", { xmlns = xmlns_hints }):up();
	self:deliver(message, self:admins());
end

function group_methods:link_element()
	return st.stanza("new-link", { xmlns = xmlns_groups, token = self.data.link });
end

-- Parsing ---------------------------------------------------------------------------------

local function parse_info(el)
	local changes = {};
	for _, field in ipairs { { "name", 100 }, { "description", 2048 } } do
		local child = get_child(el, field[1]);
		if child then
			local text = child:get_text() or "";
			if (utf8_length(text) or math.huge) > field[2] then return nil, mkerr("modify", "not-acceptable", nil, nil, field[1].." is too long"); end
			changes[field[1]] = text;
		end
	end
	local avatar = get_child(el, "avatar");
	if avatar then
		if avatar.attr.url then
			if #avatar.attr.url > 2048 or not avatar.attr.url:match("^https://") then
				return nil, mkerr("modify", "not-acceptable", nil, nil, "Invalid avatar");
			end
			changes.avatar = { url = avatar.attr.url, type = avatar.attr.type, size = avatar.attr.size, sha256 = avatar.attr.sha256 };
		else
			changes.avatar = "";
		end
	end
	return changes;
end

local function parse_policy(el)
	local changes = {};
	for _, name in ipairs(policy_order) do
		local value = el.attr[name];
		if value then
			if name == "approval" or name == "read-positions" then
				value = ({ ["true"] = "true", ["1"] = "true", ["false"] = "false", ["0"] = "false" })[value];
			elseif name == "expire" then
				value = value:match("^%d+$") and #value < 11 and int(tonumber(value)) or nil;
			elseif not policy_values[name][value] then
				value = nil;
			end
			if not value then return nil, mkerr("modify", "bad-request", nil, nil, "Invalid value of "..name); end
			changes[name] = value;
		end
	end
	return changes;
end

local function parse_name(name)
	if not name or name == "" then return nil; end
	return (utf8_length(name) or 101) <= 100 and name or nil;
end

local function account_jid(jid)
	jid = jid and jid_prep(jid);
	if jid and jid:find("@", 1, true) and not jid_resource(jid) then return jid; end
end

-- Membership --------------------------------------------------------------------------------

function group_methods:count()
	local n = 0;
	for _ in pairs(self.data.members) do n = n + 1; end
	return n;
end

-- Makes sure that there is an owner. Returns who became one.
local function succession(data)
	local best_jid, best;
	for jid, member in pairs(data.members) do
		if member.role == "owner" then return nil; end
		if not best or rank[member.role] > rank[best.role]
		or member.role == best.role and member.since < best.since then
			best_jid, best = jid, member;
		end
	end
	if best then best.role = "owner"; end
	return best_jid;
end

function group_methods:update_index()
	local index = open_groups:get("open") or {};
	local is_open = self.data and self.data.policy.join == "open" or nil;
	if index[self.localpart] ~= is_open then
		index[self.localpart] = is_open;
		open_groups:set("open", index);
	end
end

function group_methods:destroy(actor)
	local data = self.data;
	module:log("info", "Group %s is deleted", self.jid);
	local concerned = {};
	for _, list in ipairs { data.members, data.invited, data.requested } do
		for jid in pairs(list) do concerned[jid] = true; end
	end
	if self.mls:exists() then self.mls:discard(); end
	self.deleted, data.policy.join = true, "invite";
	self:update_index();
	loaded:set(self.localpart, nil);
	states:set(self.localpart, nil);
	log_store:delete(self.localpart);
	position_store:set(self.localpart, nil);
	for jid in pairs(concerned) do
		request(self.jid, jid, st.stanza("removed", { xmlns = xmlns_groups, reason = "deleted", actor = actor })):next(nil, function () end);
	end
	self:changed("deleted");
end

-- Proposals that a change of membership leads to, for the same entry
function group_methods:mls_changes()
	if not self:encrypted() or not self.mls:exists() then return {}; end
	local new, discarded = self.mls:sync();
	if discarded or #new == 0 then return {}; end
	return { self.mls:proposals_element(new) };
end

-- valid() is asked once the KeyPackages are there, recorded() is called before
-- anything is delivered
function group_methods:add_member(jid, options)
	local ready = promise.resolve();
	if self:encrypted() and self.mls:exists() then ready = self.mls:refresh(jid); end
	return ready:next(function ()
		local data = self.data;
		if data.members[jid] then
			if options.recorded then options.recorded(); end
			return;
		end
		if self.deleted or data.banned[jid] or not options.valid() then
			return promise.reject(mkerr("cancel", "item-not-found"));
		elseif self:count() >= max_members then
			return promise.reject(mkerr("wait", "resource-constraint", nil, nil, "The group is full"));
		end
		local seen_by_admins = data.invited[jid] or data.requested[jid];
		data.invited[jid], data.requested[jid], data.trouble[jid] = nil, nil, nil;
		data.members[jid] = { role = "member", since = data.seq + 1, joined = now(), name = options.name };
		-- If this discards the MLS group, an entry of its own comes first
		local proposals = self:mls_changes();
		data.members[jid].since = data.seq + 1;
		local message = self:append(nil, { actor = options.actor }, proposals,
			st.stanza("change", { xmlns = xmlns_groups }):tag("add", { jid = jid, role = "member", name = options.name }):up());
		if options.recorded then options.recorded(); end
		self:deliver(message);
		if seen_by_admins then self:tell_admins(options.actor, { member_element(jid, { status = "member" }) }); end
	end);
end

-- Ends a membership inside of a change; 'change' collects what goes into the log
local function drop_member(self, jid, change)
	local data = self.data;
	local member = data.members[jid];
	data.members[jid], data.trouble[jid] = nil, nil;
	change:tag("remove", { jid = jid }):up();
	if data.link and rank[member.role] >= rank.admin then
		data.link = token();
		return true;
	end
end

function group_methods:after_removal(jid)
	self.mls:forget(jid);
	local positions = position_store:get(self.localpart);
	if positions and positions[jid] then
		positions[jid] = nil;
		position_store:set(self.localpart, positions);
	end
	self.dirty[jid] = nil;
end

-- Leaving, and removal by the service itself
function group_methods:end_membership(jid, actor, notify_reason, recorded)
	local data = self.data;
	local change = st.stanza("change", { xmlns = xmlns_groups });
	local new_link = drop_member(self, jid, change);
	if not next(data.members) then
		if recorded then recorded(); end
		return self:destroy(actor);
	end
	local owner = succession(data);
	if owner then change:tag("role", { jid = owner, role = "owner" }):up(); end
	local message = self:append(nil, { actor = actor }, self:mls_changes(), change);
	self:after_removal(jid);
	self:save();
	if recorded then recorded(); end
	self:deliver(message);
	if new_link then self:tell_admins(nil, { self:link_element() }); end
	if notify_reason then
		request(self.jid, jid, st.stanza("removed", { xmlns = xmlns_groups, reason = notify_reason, actor = actor })):next(nil, function () end);
	end
	self:changed("members");
end

-- Offers membership. Resolves to "accepted", "pending" or "failed".
function group_methods:offer(jid)
	local invite = self.data.invited[jid];
	return request(self.jid, jid, st.stanza("offer", { xmlns = xmlns_groups, inviter = invite.inviter, expires = datetime.datetime(math.floor(invite.time + invite_lifetime)) })
		:add_child(info_element(self.data.info))):next(function (reply)
			local offered = reply:get_child("offered", xmlns_groups);
			if not offered then return "failed"; end
			local current = self.data.invited[jid];
			if current and current.id == invite.id then
				current.offered = true;
				current.name = parse_name(offered.attr.name);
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
function group_methods:is_invited(jid, invite)
	local current = self.data.invited[jid];
	return current ~= nil and current.id == invite.id;
end

function group_methods:settle_offer(jid, status)
	local invite = self.data.invited[jid];
	if self.deleted or not invite then return; end
	if status == "failed" then
		self.data.invited[jid] = nil;
		self:save();
		self:tell_admins(nil, { admin_member(self, jid) });
	elseif status == "accepted" then
		self:add_member(jid, {
			actor = invite.inviter, name = invite.name;
			valid = function () return self:is_invited(jid, invite); end;
		}):next(nil, function (e) module:log("warn", "Could not add %s to %s: %s", jid, self.jid, reason(e)); end);
	end
end

-- Offers membership to several accounts and calls answer(statuses) as soon as
-- all have answered, or after a while. Only then are members added.
function group_methods:invite(list, answer)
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

local function apply_info(info, changes)
	local changed = {};
	local any = false;
	for name, value in pairs(changes) do
		local new = value ~= "" and value or nil;
		local same = new == info[name];
		if type(new) == "table" and type(info[name]) == "table" then
			same = new.url == info[name].url and new.sha256 == info[name].sha256 and new.type == info[name].type and new.size == info[name].size;
		end
		if not same then
			info[name], changed[name], any = new, value, true;
		end
	end
	if not any then return nil; end
	local el = st.stanza("info", { xmlns = xmlns_groups });
	for _, name in ipairs { "name", "description" } do
		if changed[name] then el:text_tag(name, changed[name]); end
	end
	if changed.avatar then el:tag("avatar", changed.avatar ~= "" and changed.avatar or nil):up(); end
	return el;
end

local function may_create(jid)
	local _, domain = jid_split(jid);
	if restrict_creation == false then return true; end
	if restrict_creation == "local" and (prosody.hosts[domain] and prosody.hosts[domain].type == "local"
	or host:sub(-#domain - 1) == "."..domain) then return true; end
	return module:get_option_inherited_set("admins", {}):contains(jid);
end

local function handle_create(origin, stanza, el)
	local creator = stanza.attr.from;
	if jid_resource(creator) or not creator:find("@", 1, true) then return send_error(origin, stanza, forbidden("Sent by a client")); end
	if not may_create(creator) then return send_error(origin, stanza, mkerr("cancel", "not-allowed")); end
	local info_el, policy_el = get_child(el, "info"), get_child(el, "policy");
	local info, err, policy = {}, nil, {};
	if info_el then info, err = parse_info(info_el); end
	if err then return send_error(origin, stanza, err); end
	if policy_el then policy, err = parse_policy(policy_el); end
	if err then return send_error(origin, stanza, err); end
	local invite, status = {}, {};
	for child in el:childtags("member") do
		local jid = account_jid(child.attr.jid);
		if not jid then return send_error(origin, stanza, mkerr("modify", "jid-malformed")); end
		if jid ~= creator and not status[jid] then
			status[jid] = "invited";
			invite[#invite+1] = jid;
		end
	end
	if #invite >= max_members or #invite > invites_per_hour then return send_error(origin, stanza, mkerr("wait", "resource-constraint")); end

	local name = parse_name(el.attr.name);
	local data = {
		info = {}, policy = {}, seq = 0, version = 0, created = now();
		members = { [creator] = { role = "owner", since = 1, joined = now(), name = name } };
		invited = {}, requested = {}, banned = {}, trouble = {};
	};
	local info_change = apply_info(data.info, info);
	for k, v in pairs(default_policy) do data.policy[k] = policy[k] or v; end
	if data.policy.join == "link" then data.link = token(); end
	for _, jid in ipairs(invite) do data.invited[jid] = { id = new_id(), inviter = creator, time = now() }; end

	local group = init_group((random_bytes(16):gsub(".", function (c) return ("%02x"):format(c:byte()); end)), data);
	group.recent = {};
	local change = st.stanza("change", { xmlns = xmlns_groups });
	change:tag("add", { jid = creator, role = "owner", name = name }):up();
	if info_change then change:add_child(info_change); end
	change:add_child(policy_element(data.policy));
	local message = group:append(nil, { actor = creator }, nil, change);
	loaded:set(group.localpart, group);
	group:update_index();
	module:log("info", "%s created %s", creator, group.jid);

	group:invite(invite, function (statuses)
		local created = st.stanza("created", { xmlns = xmlns_groups, jid = group.jid, version = "1" });
		for _, jid in ipairs(invite) do
			created:tag("member", { jid = jid, status = statuses[jid] == "failed" and "failed" or "invited" }):up();
		end
		reply_with(origin, stanza, created);
		group:deliver(message, { creator });
	end);
	return true;
end

local handlers = {}; -- [type:name] = function (group, origin, stanza, element, bare JID of the sender)

-- Requests that come from the account server
handlers["set:accept"] = function (group, origin, stanza, el, from)
	local data = group.data;
	if data.members[from] then return reply_with(origin, stanza); end
	local invite = data.invited[from];
	if not invite or invite.time < now() - invite_lifetime then return send_error(origin, stanza, not_found()); end
	group:add_member(from, {
		actor = invite.inviter, name = parse_name(el.attr.name) or invite.name;
		valid = function () return group:is_invited(from, invite); end;
		recorded = function () reply_with(origin, stanza); end;
	}):next(nil, function (e) send_error(origin, stanza, e); end);
end

local function may_join(group, jid, given)
	local data = group.data;
	if data.banned[jid] then return false; end
	return data.members[jid] or data.invited[jid] or data.policy.join == "open"
		or data.policy.join == "link" and given ~= nil and given == data.link;
end

handlers["set:join"] = function (group, origin, stanza, el, from)
	local data = group.data;
	if not may_join(group, from, el.attr.token) then return send_error(origin, stanza, not_found()); end
	local function joined(status)
		return function () reply_with(origin, stanza, st.stanza("joined", { xmlns = xmlns_groups, status = status })); end
	end
	if data.members[from] then return joined("member")(); end
	local name = parse_name(el.attr.name);
	if data.policy.approval == "true" and not data.invited[from] then
		local count = 0;
		for _ in pairs(data.requested) do count = count + 1; end
		if not data.requested[from] and count >= 1000 then return send_error(origin, stanza, mkerr("wait", "resource-constraint")); end
		local is_new = not data.requested[from];
		data.requested[from] = { time = now(), name = name };
		group:save();
		joined("requested")();
		if is_new then group:tell_admins(from, { admin_member(group, from) }); end
		return;
	end
	group:add_member(from, {
		actor = from, name = name;
		valid = function () return may_join(group, from, el.attr.token); end;
		recorded = joined("member");
	}):next(nil, function (e) send_error(origin, stanza, e); end);
end

handlers["set:leave"] = function (group, origin, stanza, _, from)
	local data = group.data;
	if data.members[from] then
		return group:end_membership(from, from, nil, function () reply_with(origin, stanza); end);
	elseif data.invited[from] or data.requested[from] then
		data.invited[from], data.requested[from] = nil, nil;
		group:save();
		reply_with(origin, stanza);
		return group:tell_admins(from, { admin_member(group, from) });
	end
	return send_error(origin, stanza, not_found());
end

local account_requests = { ["set:accept"] = true, ["set:join"] = true, ["set:leave"] = true };

handlers["get:preview"] = function (group, origin, stanza, el, from)
	if not may_join(group, from, el.attr.token) then return send_error(origin, stanza, not_found()); end
	reply_with(origin, stanza, st.stanza("preview", {
		xmlns = xmlns_groups, members = int(group:count()), approval = group.data.policy.approval;
	}):add_child(info_element(group.data.info)));
end

handlers["get:state"] = function (group, origin, stanza, el, from)
	local data = group.data;
	local state = st.stanza("state", { xmlns = xmlns_groups, version = int(data.version), seq = int(data.seq) });
	local since = tonumber(el.attr.since);
	local changes;
	if since and since >= data.version then
		changes = {};
	elseif since and since >= data.members[from].since and data.version - since <= 500 then
		changes = {};
		local start = group:find_entry(since);
		local iter = start and log_store:find(group.localpart, { after = start, limit = 501 });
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
		state:add_child(info_element(data.info)):add_child(policy_element(data.policy));
	end
	if group:may(from, "admin") and not after then
		if data.link then state:tag("link", { token = data.link }):up(); end
	end
	if not changes then
		local list = group:member_list();
		local count, first, last = 0, nil, nil;
		for _, jid in ipairs(list) do
			if not after or jid > after then
				if set and set.max and count >= set.max then more = true; break; end
				local member = data.members[jid];
				state:tag("member", { jid = jid, role = member.role, since = int(member.since), name = member.name }):up();
				first, last, count = first or jid, jid, count + 1;
			end
		end
		if set then set = rsm.generate({ first = first, last = last, count = #list }); end
	end
	if group:may(from, "admin") and not more then
		for _, kind in ipairs { "invited", "requested", "banned" } do
			for jid in pairs(data[kind]) do state:add_child(admin_member(group, jid)); end
		end
	end
	if set and not changes then state:add_child(set); end
	reply_with(origin, stanza, state);
end

handlers["get:positions"] = function (group, origin, stanza)
	local el = st.stanza("positions", { xmlns = xmlns_groups });
	if group.data.policy["read-positions"] == "true" then
		for jid, p in pairs(position_store:get(group.localpart) or {}) do
			el:tag("position", { jid = jid, delivered = p.delivered and int(p.delivered), displayed = p.displayed and int(p.displayed) }):up();
		end
	end
	reply_with(origin, stanza, el);
end

local function copy_table(t)
	local new = {};
	for k, v in pairs(t) do new[k] = type(v) == "table" and copy_table(v) or v; end
	return new;
end

local change_types = {};
-- Each returns an error if the change is not possible. 'c' collects the effects:
-- c.log (change element of the entry), c.admin (JIDs), c.invite, c.ended, c.new_link

function change_types.info(group, el, from, c)
	if not group:may(from, "edit-info") then return forbidden(); end
	local changes, err = parse_info(el);
	if not changes then return err; end
	local changed = apply_info(group.data.info, changes);
	if changed then c.log:add_child(changed); end
end

function change_types.policy(group, el, from, c)
	if not group:may(from, "admin") then return forbidden(); end
	local changes, err = parse_policy(el);
	if not changes then return err; end
	local policy, changed = group.data.policy, nil;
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
	c.log:add_child(policy_element(policy, changed));
	if changed.join and policy.join == "link" and not group.data.link then
		group.data.link, c.new_link = token(), true;
	end
	if changed["read-positions"] and policy["read-positions"] == "false" then c.clear_positions = true; end
end

function change_types.add(group, el, from, c)
	if not group:may(from, "add") then return forbidden(); end
	local jid = account_jid(el.attr.jid);
	local data = group.data;
	if not jid then return mkerr("modify", "jid-malformed"); end
	if data.members[jid] then return; end
	if data.banned[jid] then
		-- Ordinary members don't get to know about bans
		return group:may(from, "admin") and mkerr("cancel", "conflict", nil, nil, "The account is banned") or forbidden();
	end
	if data.requested[jid] and not group:may(from, "admin") then return forbidden(); end
	local pending = #c.invite;
	for _ in pairs(data.invited) do pending = pending + 1; end
	if group:count() + pending >= max_members then return mkerr("wait", "resource-constraint", nil, nil, "The group is full"); end
	if data.invited[jid] and data.invited[jid].time < now() - invite_lifetime then data.invited[jid] = nil; end
	if data.invited[jid] and data.invited[jid].offered then
		c.already[#c.already+1] = jid;
		return;
	end
	local limit = group.invites:get(from);
	if not limit then
		limit = throttle.create(invites_per_hour, 3600);
		group.invites:set(from, limit);
	end
	if not limit:poll(1) then return mkerr("wait", "resource-constraint", nil, nil, "Too many invitations"); end
	data.requested[jid] = nil;
	data.invited[jid] = { id = new_id(), inviter = from, time = now() };
	c.invite[#c.invite+1] = jid;
	c.admin[#c.admin+1] = jid;
end

local function remove(group, jid, from, c, ban)
	if not group:may(from, "admin") then return forbidden(); end
	local data = group.data;
	local member = data.members[jid];
	if member then
		if member.role == "owner" or member.role == "admin" and not group:may(from, "owner") or jid == from then return forbidden(); end
		c.new_link = drop_member(group, jid, c.log) or c.new_link;
		c.ended[#c.ended+1] = { jid, ban and "banned" or "removed", true };
		if ban then c.admin[#c.admin+1] = jid; end
	elseif data.requested[jid] or data.invited[jid] then
		c.ended[#c.ended+1] = { jid, ban and "banned" or data.requested[jid] and "rejected" or "withdrawn" };
		data.requested[jid], data.invited[jid] = nil, nil;
		c.admin[#c.admin+1] = jid;
	elseif ban then
		c.admin[#c.admin+1] = jid;
	end
end

function change_types.remove(group, el, from, c)
	local jid = account_jid(el.attr.jid);
	if not jid then return mkerr("modify", "jid-malformed"); end
	return remove(group, jid, from, c);
end

function change_types.ban(group, el, from, c)
	local jid = account_jid(el.attr.jid);
	if not jid then return mkerr("modify", "jid-malformed"); end
	if group.data.banned[jid] then return not group:may(from, "admin") and forbidden() or nil; end
	local err = remove(group, jid, from, c, true);
	if not err then group.data.banned[jid] = true; end
	return err;
end

function change_types.unban(group, el, from, c)
	if not group:may(from, "admin") then return forbidden(); end
	local jid = account_jid(el.attr.jid);
	if not jid then return mkerr("modify", "jid-malformed"); end
	if not group.data.banned[jid] then return; end
	group.data.banned[jid] = nil;
	c.admin[#c.admin+1] = jid;
end

function change_types.role(group, el, from, c)
	if not group:may(from, "owner") then return forbidden(); end
	local jid, role = account_jid(el.attr.jid), el.attr.role;
	local member = group.data.members[jid or ""];
	if not rank[role or ""] then return mkerr("modify", "bad-request"); end
	if not member then return mkerr("cancel", "item-not-found"); end
	if member.role == role then return; end
	member.role = role;
	c.log:tag("role", { jid = jid, role = role }):up();
end

function change_types.name(group, el, from, c)
	local text = el:get_text() or "";
	local name = parse_name(text);
	if text ~= "" and not name then return mkerr("modify", "not-acceptable", nil, nil, "The name is too long"); end
	local member = group.data.members[from];
	if member.name == name then return; end
	member.name = name;
	c.log:text_tag("name", text);
end

change_types["new-link"] = function (group, _, from, c)
	if not group:may(from, "admin") then return forbidden(); end
	group.data.link, c.new_link = token(), true;
end

handlers["set:change"] = function (group, origin, stanza, el, from)
	if #el.tags == 0 then return send_error(origin, stanza, mkerr("modify", "bad-request")); end
	if get_child(el, "delete") then
		if #el.tags > 1 then return send_error(origin, stanza, mkerr("modify", "bad-request")); end
		if not group:may(from, "owner") then return send_error(origin, stanza, forbidden()); end
		reply_with(origin, stanza, st.stanza("changed", { xmlns = xmlns_groups, version = int(group.data.version) }));
		return group:destroy(from);
	end

	local before = group.data;
	local mls_data = before.mls;
	before.mls = nil; -- belongs to the Delivery Service and is not changed here
	local draft = copy_table(before);
	before.mls, draft.mls = mls_data, mls_data;
	group.data = draft;
	local c = { log = st.stanza("change", { xmlns = xmlns_groups }), admin = {}, invite = {}, already = {}, ended = {} };
	local ok, err = pcall(function ()
		for _, child in ipairs(el.tags) do
			local apply = change_types[child.name];
			if not apply or child.attr.xmlns ~= xmlns_groups then return mkerr("modify", "bad-request", nil, nil, "Unknown change"); end
			local e = apply(group, child, from, c);
			if e then return e; end
		end
	end);
	if not ok or err then
		group.data = before;
		return send_error(origin, stanza, err);
	end
	-- Callbacks hold on to the original table, so it is updated in place
	for k in pairs(before) do before[k] = draft[k]; end
	for k, v in pairs(draft) do before[k] = v; end
	group.data = before;

	local data = before;
	local owner = succession(data);
	if owner then c.log:tag("role", { jid = owner, role = "owner" }):up(); end
	local message;
	if #c.log.tags > 0 then
		message = group:append(nil, { actor = from }, group:mls_changes(), c.log);
	end
	for _, ended in ipairs(c.ended) do
		if ended[3] then group:after_removal(ended[1]); end
	end
	if c.clear_positions then
		group.dirty = {};
		position_store:set(group.localpart, nil);
	end
	group:save();
	group:update_index();
	local version = data.version;

	local function finish(statuses)
		local changed = st.stanza("changed", { xmlns = xmlns_groups, version = int(version) });
		for _, jid in ipairs(c.already) do changed:tag("member", { jid = jid, status = "invited" }):up(); end
		for _, jid in ipairs(c.invite) do
			changed:tag("member", { jid = jid, status = statuses[jid] == "failed" and "failed" or "invited" }):up();
		end
		reply_with(origin, stanza, changed);
	end
	if #c.invite == 0 then finish({}); end
	if message then group:deliver(message); end
	local admin = {};
	for _, jid in ipairs(c.admin) do admin[#admin+1] = admin_member(group, jid); end
	if c.new_link then admin[#admin+1] = group:link_element(); end
	group:tell_admins(from, admin);
	for _, ended in ipairs(c.ended) do
		request(group.jid, ended[1], st.stanza("removed", { xmlns = xmlns_groups, reason = ended[2], actor = from })):next(nil, function (e)
			module:log("info", "Could not tell %s about the end of the membership: %s", ended[1], reason(e));
		end);
	end
	if message then group:changed("state"); end
	if #c.invite > 0 then group:invite(c.invite, finish); end
end

-- MLS ---------------------------------------------------------------------------------------------

local function handle_mls(group, origin, stanza, el, from)
	if el.name == "devices-changed" then
		if jid_resource(stanza.attr.from) then return send_error(origin, stanza, forbidden()); end
		reply_with(origin, stanza);
		if group:encrypted() then group.mls:devices_changed(from); end
		return true;
	end
	if not group:encrypted() then
		return send_error(origin, stanza, mkerr("cancel", "not-allowed", nil, nil, "This group is not encrypted"));
	elseif el.name == "reset" and not group:may(from, "admin") then
		return send_error(origin, stanza, forbidden());
	end
	return group.mls:handle_request(origin, stanza, nil);
end

-- Archive -------------------------------------------------------------------------------------------

local query_form = dataform {
	{ name = "FORM_TYPE", type = "hidden", value = xmlns_mam };
	{ name = "start", type = "text-single", datatype = "xs:dateTime" };
	{ name = "end", type = "text-single", datatype = "xs:dateTime" };
	{ name = "first", var = "{"..xmlns_groups.."}first-seq", type = "text-single" };
	{ name = "last", var = "{"..xmlns_groups.."}last-seq", type = "text-single" };
};

local function handle_archive(group, origin, stanza, el, from)
	if stanza.attr.type == "get" then return reply_with(origin, stanza, st.stanza("query", { xmlns = xmlns_mam }):add_child(query_form:form())); end
	local form = el:get_child("x", "jabber:x:data");
	local fields, field_errors = {}, nil;
	if form then fields, field_errors = query_form:data(form); end
	if field_errors then return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, select(2, next(field_errors)))); end
	local first, last = tonumber(fields.first), tonumber(fields.last);
	local member = group.data.members[from];
	local set = rsm.get(el) or {};
	local max = math.min(set.max or 50, max_page);
	local since = math.max(member.since, first or 1);

	local query = {
		start = fields.start, ["end"] = fields["end"], limit = max + 1;
		after = set.after, before = type(set.before) == "string" and set.before or nil, reverse = set.before and true or false;
	};
	if not query.after and not query.reverse then
		-- Start right behind the entry before the first one
		if since > 1 then query.after = group:find_entry(since - 1); end
	elseif query.reverse and since > 1 then
		query.after = query.after or group:find_entry(since - 1);
	end
	local iter = log_store:find(group.localpart, query);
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
		message = with_id(group, message, id);
		message.attr.xmlns = "jabber:client";
		origin.send(st.message({ from = group.jid, to = stanza.attr.from })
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

function group_methods:erase(id, message)
	local entry = message:get_child("entry", xmlns_groups);
	local empty = self:message(message.attr.id, { seq = entry.attr.seq, deleted = "true" });
	local ok, err = log_store:set(self.localpart, id, empty);
	if not ok then module:log("error", "Could not delete message in %s: %s", self.jid, err); end
	return ok;
end

local function handle_moderation(group, origin, stanza, el, from)
	if not group:may(from, "admin") then return send_error(origin, stanza, forbidden()); end
	local id = el.attr.id;
	if not id or not el:get_child("retract", xmlns_retract) then return send_error(origin, stanza, mkerr("modify", "bad-request")); end
	local message = log_store:get(group.localpart, id);
	if not message or not has_content(message) then return send_error(origin, stanza, not_found()); end
	if not group:erase(id, message) then return send_error(origin, stanza, mkerr("wait", "internal-server-error")); end
	local retract = st.stanza("retract", { xmlns = xmlns_retract, id = id })
		:tag("moderated", { xmlns = xmlns_moderate, by = from }):up();
	local text = el:get_child_text("reason");
	if text then retract:text_tag("reason", text); end
	reply_with(origin, stanza);
	group:log(nil, { actor = from }, { retract });
	return true;
end

-- Dispatcher ---------------------------------------------------------------------------------------------

local function handle_disco(group, origin, stanza, from)
	if not group or not (group.data.members[from] or group.data.invited[from] or group.data.policy.join == "open") then
		return send_error(origin, stanza, not_found());
	end
	local query = st.stanza("query", { xmlns = xmlns_disco_info })
		:tag("identity", { category = "conference", type = "group", name = group.data.info.name }):up();
	for _, var in ipairs { xmlns_disco_info, xmlns_groups, xmlns_mls, xmlns_mam, xmlns_sid, xmlns_moderate } do
		query:tag("feature", { var = var }):up();
	end
	module:fire_event("group-disco-info", { group = group, reply = query });
	return reply_with(origin, stanza, query);
end

local function clear_trouble(group, jid)
	if group.data.trouble[jid] then
		group.data.trouble[jid] = nil;
		group:save();
	end
end

module:hook("iq/bare", ds.guard(function (event)
	local origin, stanza = event.origin, event.stanza;
	local iq_type = stanza.attr.type;
	if iq_type ~= "get" and iq_type ~= "set" then return; end
	local el = stanza.tags[1];
	local from = jid_bare(stanza.attr.from);
	local group = get_group((jid_split(stanza.attr.to)));
	local xmlns, name = el.attr.xmlns, iq_type..":"..el.name;

	if name == "get:query" and xmlns == xmlns_disco_info then return handle_disco(group, origin, stanza, from); end
	-- Outsiders can't tell whether a group exists
	if not group then return send_error(origin, stanza, not_found()); end
	if xmlns == xmlns_groups and account_requests[name] then
		if jid_resource(stanza.attr.from) then return send_error(origin, stanza, forbidden("Send this to your own account")); end
		handlers[name](group, origin, stanza, el, from);
		return true;
	elseif xmlns == xmlns_groups and name == "get:preview" then
		handlers[name](group, origin, stanza, el, from);
		return true;
	end
	if not group.data.members[from] then return send_error(origin, stanza, not_found()); end
	clear_trouble(group, from);

	if xmlns == xmlns_groups and handlers[name] then
		handlers[name](group, origin, stanza, el, from);
		return true;
	elseif xmlns == xmlns_mls then
		return handle_mls(group, origin, stanza, el, from);
	elseif xmlns == xmlns_mam and el.name == "query" then
		return handle_archive(group, origin, stanza, el, from);
	elseif xmlns == xmlns_moderate and name == "set:moderate" then
		return handle_moderation(group, origin, stanza, el, from);
	elseif xmlns and module:fire_event("group-iq/"..xmlns, {
		group = group, origin = origin, stanza = stanza, element = el, from = from;
	}) then
		return true;
	end
	return send_error(origin, stanza, mkerr("cancel", "feature-not-implemented"));
end), 1);

module:hook("iq-set/host/"..xmlns_groups..":create", ds.guard(function (event)
	return handle_create(event.origin, event.stanza, event.stanza.tags[1]);
end));

module:hook("host-disco-items", function (event)
	for localpart in pairs(open_groups:get("open") or {}) do
		local group = get_group(localpart);
		if group then event.reply:tag("item", { jid = group.jid, name = group.data.info.name }):up(); end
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

-- Read positions (section 12) ------------------------------------------------------------------------------

function group_methods:position(jid, el)
	if self.data.policy["read-positions"] ~= "true" then return; end
	local all = position_store:get(self.localpart) or {};
	local p = all[jid] or {};
	local changed;
	for _, name in ipairs { "delivered", "displayed" } do
		local value = tonumber(el.attr[name]);
		if value and value % 1 == 0 and value > (p[name] or 0) and value <= self.data.seq then p[name], changed = value, true; end
	end
	if not changed then return; end
	all[jid] = p;
	position_store:set(self.localpart, all);
	self.dirty[jid] = p;
	if self.position_timer then return; end
	self.position_timer = true;
	module:add_timer(position_interval, function ()
		self.position_timer = nil;
		if self.deleted or not next(self.dirty) then return; end
		local positions = st.stanza("positions", { xmlns = xmlns_groups });
		for account, pos in pairs(self.dirty) do
			positions:tag("position", {
				jid = account, delivered = pos.delivered and int(pos.delivered), displayed = pos.displayed and int(pos.displayed);
			}):up();
		end
		self.dirty = {};
		self:deliver(self:message(new_id(), {}):add_child(positions):tag("no-store", { xmlns = xmlns_hints }):up());
	end);
end

-- Messages (section 10.2) -------------------------------------------------------------------------------------

-- Errors that come back from the members' servers
local function handle_bounce(stanza)
	local group = get_group((jid_split(stanza.attr.to)));
	local jid = jid_bare(stanza.attr.from);
	if not group or not group.data.members[jid] then return; end
	local _, condition = stanza:get_error();
	local kind = (condition == "item-not-found" or condition == "gone") and "gone"
		or (condition == "remote-server-not-found" or condition == "remote-server-timeout") and "unreachable" or nil;
	if not kind then return; end
	local trouble = group.data.trouble[jid];
	if not trouble or trouble.kind ~= kind then
		group.data.trouble[jid] = { since = now(), kind = kind };
		group:save();
	elseif kind == "gone" and trouble.since < now() - gone_after then
		module:log("info", "Removing %s from %s, the account does not exist any more", jid, group.jid);
		group:end_membership(jid, nil);
	end
end

local not_in_messages = { proposals = true, commit = true, welcome = true, reset = true };

module:hook("message/bare", function (event)
	local origin, stanza = event.origin, event.stanza;
	if stanza.attr.type == "error" then
		handle_bounce(stanza);
		return true;
	end
	local from = jid_bare(stanza.attr.from);
	local group = get_group((jid_split(stanza.attr.to)));
	if not group then return send_error(origin, stanza, not_found()); end
	local data = group.data;
	if not data.members[from] then return send_error(origin, stanza, forbidden("Not a member")); end
	clear_trouble(group, from);
	if stanza.attr.type ~= "groupchat" then return send_error(origin, stanza, mkerr("modify", "bad-request")); end

	local limit = group.messages:get(from);
	if not limit then
		limit = throttle.create(messages_per_minute, 60);
		group.messages:set(from, limit);
	end
	if not limit:poll(1) then return send_error(origin, stanza, mkerr("wait", "resource-constraint")); end

	local position = stanza:get_child("position", xmlns_groups);
	if position then
		group:position(from, position);
		return true;
	end

	for _, child in ipairs(stanza.tags) do
		if child.attr.xmlns == xmlns_mls and not_in_messages[child.name] then
			return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "Has to be sent as an iq"));
		end
	end
	if not group:may(from, "send") then return send_error(origin, stanza, forbidden("Only admins can send messages")); end
	local id = stanza.attr.id;
	if not id or id == "" or #id > 200 then return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "Missing id")); end

	local ephemeral = stanza:get_child("no-store", xmlns_hints) ~= nil;
	local known = group.recent[from.." "..id];
	if known and known.time > now() - 86400 and not ephemeral then
		local key, message = group:find_entry(known.seq);
		if key then group:deliver(with_id(group, message, key), { from }); end
		return true;
	end

	if group:encrypted() then
		if not stanza:get_child("encrypted", xmlns_mls) or stanza:get_child("body")
		or stanza:get_child("subject") or stanza:get_child("thread") then
			return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "This group is encrypted"));
		end
		local e = group.mls:refuse_message(stanza);
		if e then return send_error(origin, stanza, e); end
	end

	local children = {};
	for _, child in ipairs(stanza.tags) do
		local forged = child.name == "entry" and child.attr.xmlns == xmlns_groups
			or child.name == "stanza-id" and child.attr.xmlns == xmlns_sid and child.attr.by == group.jid
			or child.name == "retract" and child.attr.xmlns == xmlns_retract and child:get_child("moderated", xmlns_moderate);
		if not forged then
			child = st.clone(child);
			children[#children+1] = child;
		end
	end
	if ephemeral then
		local message = group:message(id, { actor = from, stamp = datetime.datetime() });
		for _, child in ipairs(children) do message:add_child(child); end
		group:deliver(message);
	else
		local expire = tonumber(data.policy.expire) > 0 and data.policy.expire or nil;
		if expire and not data.expiring_since then
			data.expiring_since = now();
			group:save();
		end
		local seq = group:log(id, { actor = from, expire = expire }, children);
		group.recent[from.." "..id] = { seq = seq, time = now() };
	end
	return true;
end, 1);

-- Maintenance -------------------------------------------------------------------------------------------------------

local function each_group(callback)
	local list = {};
	for localpart in states:users() do list[#list+1] = localpart; end
	for _, localpart in ipairs(list) do
		local group = get_group(localpart);
		if group then
			local ok, err = pcall(callback, group);
			if not ok then module:log("error", "Maintenance of %s: %s", group.jid, err); end
		end
	end
end

module:hourly("Maintain groups", function ()
	each_group(function (group)
		local data = group.data;
		for key, known in pairs(group.recent) do
			if known.time < now() - 86400 then group.recent[key] = nil; end
		end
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
			group:save();
			local elements = {};
			for i, jid in ipairs(expired) do elements[i] = admin_member(group, jid); end
			group:tell_admins(nil, elements);
		end
		if #again > 0 then group:invite(again, function () end); end

		-- Messages say themselves when they expire, the policy may have changed since
		if data.expiring_since then
			local found, since = {}, nil;
			for id, message, when in log_store:find(group.localpart, { start = data.expiring_since - 1 }) or function () end do
				local expire = has_content(message) and tonumber(message:get_child("entry", xmlns_groups).attr.expire);
				if expire and when + expire <= now() then
					found[#found+1] = { id, message };
				elseif expire then
					since = since or when;
				end
			end
			for _, item in ipairs(found) do group:erase(item[1], item[2]); end
			if data.expiring_since ~= since then
				data.expiring_since = since;
				group:save();
			end
		end
	end);
end);

module:daily("Remove unreachable accounts from MLS groups", function ()
	each_group(function (group)
		local mls = group.mls;
		if not mls:exists() then return; end
		mls:expire();
		local changed;
		for jid, trouble in pairs(group.data.trouble) do
			local known = mls.data.roster and mls.data.roster[jid];
			if trouble.kind == "unreachable" and trouble.since < now() - max_unreachable and known and next(known.devices) then
				known.devices, changed = {}, true;
			end
		end
		if changed then mls:sync_and_emit(); end
	end);
end);
