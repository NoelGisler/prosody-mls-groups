-- The MLS groups of the topics (sections 8.3 to 8.6). The Delivery Service itself is mls_ds.lib.lua, as for
-- chats and spaces. This file adds what differs for mail: proposals are issued only to somebody who
-- prepares a letter, and a commit is accepted only together with the letter.
-- luacheck: globals module

local st = require "util.stanza";
local promise = require "util.promise";
local cache = require "util.cache";
local base64 = require "util.encodings".base64;
local random_bytes = require "util.random".bytes;
local now = os.time;

local host = module.host;
local mail = module:require "mod_mail_service/mail_common";
local ds = module:require "mod_mls/mls_ds";
local native, xmlns_mls, kp_key = ds.native, ds.xmlns, ds.kp_key;
local int = mail.int;

ds.serve_blobs("/mls-mail");

local plan_lifetime = 600;
local prepare_timeout = module:get_option_number("mail_service_prepare_timeout", 5);
local inline_limit = module:get_option_number("mls_inline_limit", 65536);
local quiet_days = module:get_option_number("mail_service_group_days", 90);
local ended_days = module:get_option_number("mail_service_ended_group_days", 7);

local lib = { native = native, xmlns = xmlns_mls }; -- mod_mail_service.lua adds save(topic) and members_of(thread)

local function pending() return ds.error("wait", "conflict", "proposals-pending"); end
local function stale(d) return ds.error("wait", "conflict", "stale-epoch", { epoch = int(d.epoch), ["group-id"] = d.gid }); end
local function invalid(text) return ds.error("cancel", "bad-request", "invalid-commit", nil, text); end
local function inactive() return ds.error("auth", "forbidden", "inactive-device"); end

-- The devices of the accounts -----------------------------------------------------
--
-- Known once for the whole service, as each account server announces changes to the service and not to its topics:
-- { identity, devices = { [ID] = signature key }, version (grows with each change), stale, registered (changes are
-- announced to us), time }

local roster_store = module:open_store("mail1_devices");
local rosters = cache.new(5000);

local function roster_of(account)
	local roster = rosters:get(account);
	if not roster then
		roster = roster_store:get(account);
		if roster then rosters:set(account, roster); end
	end
	return roster;
end

local function save_roster(account, roster)
	rosters:set(account, roster);
	local ok, err = roster_store:set(account, roster);
	if not ok then error("Could not store the devices of "..account..": "..tostring(err)); end
end

local function version_of(account)
	local roster = roster_of(account);
	return roster and roster.version or 0;
end

local function same_devices(roster, known)
	if roster.identity ~= known.identity then return false; end
	for id, key in pairs(known.devices) do
		if roster.devices[id] ~= key then return false; end
	end
	for id in pairs(roster.devices) do
		if not known.devices[id] then return false; end
	end
	return true;
end

local asker = ds.new { jid = host, key = host };
local asking = {};

-- Asks an account server for the active devices. Promise of the roster.
local function query(account)
	if asking[account] then return asking[account]; end
	local before = version_of(account);
	local function done() asking[account] = nil; end
	local p = asker:query_devices(account):next(function (known)
		asker.data.roster = nil;
		local roster = roster_of(account) or { version = 0, devices = {} };
		if roster.version == before then roster.stale = nil; end
		if roster.version == 0 or not same_devices(roster, known) then roster.version = roster.version + 1; end
		roster.identity, roster.devices, roster.time = known.identity, known.devices, now();
		save_roster(account, roster);
		done();
		if roster.stale then return query(account); end -- another change in the meantime
		return roster;
	end, function (e)
		done();
		return promise.reject(e);
	end);
	asking[account] = p;
	return p;
end

-- <devices-changed/>. Returns whether we know the account.
function lib.devices_changed(account)
	local roster = roster_of(account);
	if not roster or not roster.registered then return false; end
	roster.version, roster.stale = roster.version + 1, true;
	save_roster(account, roster);
	query(account):catch(function (e)
		module:log("info", "Could not get the devices of %s: %s", account, type(e) == "table" and e.condition or e);
	end);
	return true;
end

-- Forgets accounts that aren't in any topic any more, and ends their announcements
function lib.release_unused(used)
	local list = {};
	for account in roster_store:users() do
		if not used[account] then list[#list+1] = account; end
	end
	for _, account in ipairs(list) do
		local roster = roster_of(account);
		if roster and (roster.time or 0) < now() - 86400 then
			roster_store:set(account, nil);
			rosters:set(account, nil);
			if roster.registered then mail.send_iq("set", host, account, st.stanza("release", { xmlns = xmlns_mls })):catch(function () end); end
		end
	end
end

-- What is remembered between preparing and sending -----------------------------------
--
-- Only in memory. If it is lost, clients prepare again. For each topic, also for one that doesn't exist yet:
--   kps     { ["side account device"] = KeyPackage that was claimed and not used yet }
--   tried   { ["side account"] = version of the roster when we last tried to get everything for this account }
--   offers  { [side] = { gid, private, public } } for an MLS group that somebody can create
--   plans   { ["side account device"] = { time, gid, epoch, account, proposals = { { data, add, remove } } } }

local preparations = cache.new(module:get_option_number("mail_service_preparations", 5000));

local function preparation(node)
	local p = preparations:get(node);
	if not p then
		p = { kps = {}, tried = {}, offers = {}, plans = {} };
		preparations:set(node, p);
	end
	return p;
end

local function usable(kp, roster, device)
	return kp ~= nil and kp.not_after > now() and kp.identity == roster.identity and kp.key == roster.devices[device];
end

-- Compares an MLS group with the devices of the accounts that belong in it. Returns the leaves that have to be
-- removed, the KeyPackages for devices that can be added, sorted, and which devices are right: { [account] = { [device] = true } }
local function difference(leaves, members, p, side)
	local remove, add, right = {}, {}, {};
	for _, account in ipairs(members) do right[account] = {}; end
	for _, leaf in ipairs(leaves) do
		local roster = roster_of(leaf.account);
		if right[leaf.account] and roster and roster.identity == base64.encode(leaf.identity_key)
		and roster.devices[leaf.device] == base64.encode(leaf.signature_key) then
			right[leaf.account][leaf.device] = true;
		else
			remove[#remove+1] = leaf;
		end
	end
	for _, account in ipairs(members) do
		local roster = roster_of(account);
		local devices = {};
		for device in pairs(roster and roster.devices or {}) do devices[#devices+1] = device; end
		table.sort(devices);
		for _, device in ipairs(devices) do
			local kp = p.kps[side.." "..kp_key(account, device)];
			if not right[account][device] and usable(kp, roster, device) then
				add[#add+1] = { account = account, device = device, kp = kp };
			end
		end
	end
	return remove, add, right;
end

-- Asks an account server for KeyPackages, by the <invitation/> that names the author if the topic is new to the account
local function claim(topic_jid, side, account, author, devices)
	local el = mail.el("invitation", { author = author, side = side ~= "main" and side or nil })
		:tag("claim", { xmlns = xmlns_mls, suite = ds.suite });
	for _, device in ipairs(devices or {}) do el:tag("device", { id = device }):up(); end
	return mail.send_iq("set", topic_jid, account, el, 30):next(function (event)
		return event.stanza:get_child("claimed", xmlns_mls) or promise.reject(ds.error("cancel", "undefined-condition"));
	end);
end

-- Learns the devices of an account and claims what is missing for this thread
local function refresh(p, topic_jid, side, account, author, present, own_device)
	local function keep(claimed, roster)
		for device, kp in pairs(ds.read_claimed(claimed, account, roster.identity)) do
			if usable(kp, roster, device) then p.kps[side.." "..kp_key(account, device)] = kp; end
		end
	end
	local known = roster_of(account);
	if not known or not known.registered then
		-- From the claim on, changes are announced to us. So we ask for the devices only then.
		return claim(topic_jid, side, account, author):next(function (claimed)
			return query(account):next(function (roster)
				roster.registered = true;
				save_roster(account, roster);
				keep(claimed, roster);
			end);
		end);
	end
	return (known.stale and query(account) or promise.resolve(known)):next(function (roster)
		local missing, cached = {}, false;
		for device in pairs(roster.devices) do
			if not (present[account] and present[account][device]) and device ~= own_device then
				if usable(p.kps[side.." "..kp_key(account, device)], roster, device) then cached = true; else missing[#missing+1] = device; end
			end
		end
		if not missing[1] and (not author or cached) then return; end
		table.sort(missing);
		return claim(topic_jid, side, account, author, missing):next(function (claimed) keep(claimed, roster); end);
	end);
end

local refusals = { ["item-not-found"] = true, ["service-unavailable"] = true, ["forbidden"] = true, ["feature-not-implemented"] = true, ["not-allowed"] = true };

-- The Delivery Service of a thread --------------------------------------------------------

local base = getmetatable(asker).__index;

-- The state is in thread.mls: what mls_ds.lib.lua keeps, and
--   unsent  { { epoch, proposals, handshake } } commits of devices that joined by themselves, since the last letter
--   tried   { [account] = version of the roster }, as above
function lib.group(topic, side)
	topic.groups = topic.groups or {};
	local group, thread = topic.groups[side], topic.data.threads[side];
	if group and group.thread == thread then return group; end
	thread.mls = thread.mls or {};
	local jid = side == "main" and topic.jid or topic.jid.."/"..side;
	group = ds.new {
		thread = thread, data = thread.mls, key = side == "main" and topic.node or topic.node.."/"..side;
		jid = jid, kind = "group", external_only = true;
		accounts = function () return lib.members_of(thread); end;
		addresses = function () return { jid }; end;
		save_state = function () lib.save(topic); end;
		emit = function () end; -- commits wait for the next letter
		sync = function () return {}; end; -- and proposals for the next preparation, except for those from outdated()
		query_devices = function (self, account)
			-- Before an external commit is checked
			return query(account):next(function (known) self:outdated(); return known; end);
		end;
		-- Proposes the removal of all devices that don't belong in the group any more, so that somebody can join
		-- by themselves although there are old devices with another identity key. Pending until the epoch ends.
		outdated = function (self)
			local handle, d, known = self:group(), self.data, {};
			if not handle then return; end
			for _, p in ipairs(d.proposals) do known[p.leaf] = true; end
			local count = #d.proposals;
			for _, leaf in ipairs((difference(handle:leaves(), lib.members_of(thread), preparation(topic.node), side))) do
				if not known[leaf.index] then
					local data, ref = handle:propose_remove(leaf.index, base64.decode(d.private), base64.decode(d.public));
					if not data then error("Could not create a proposal for "..jid..": "..tostring(ref)); end
					table.insert(d.proposals, { leaf = leaf.index, account = leaf.account, device = leaf.device,
						data = base64.encode(data), ref = base64.encode(ref), time = now() });
				end
			end
			if #d.proposals > count then self:save(); end
		end;
		log_commit = function (self, ended, proposals, handshake)
			self.data.unsent = self.data.unsent or {};
			table.insert(self.data.unsent, { epoch = ended, proposals = proposals, handshake = handshake });
			return base.log_commit(self, ended, proposals, handshake);
		end;
		discard = function (self)
			self.data.unsent, self.data.tried = nil, nil;
			return base.discard(self);
		end;
	};
	topic.groups[side] = group;
	return group;
end

function lib.discard(topic, side)
	lib.group(topic, side):discard();
end

local function existing(topic, side)
	if not topic or not topic.data.threads[side] then return nil; end
	local group = lib.group(topic, side);
	if not group:exists() then return nil; end
	if not group:group() then -- damaged, somebody has to make a new one
		lib.discard(topic, side);
		return nil;
	end
	return group;
end

local function leaf_of(leaves, account, device)
	for _, leaf in ipairs(leaves) do
		if leaf.account == account and (not device or leaf.device == device) then return leaf; end
	end
end

-- Resolves when the promise is settled or the time is over, with the error if there was one
local function settle(p, seconds)
	return promise.new(function (resolve)
		p:next(function () resolve(nil); end, function (e) resolve(e or "failed"); end);
		module:add_timer(seconds, function () resolve("timeout"); end);
	end);
end

-- Has to be done before the reply to <state/>
function lib.before_state(topic, side)
	local work = {};
	for i, account in ipairs(lib.members_of(topic.data.threads[side])) do
		local roster = roster_of(account);
		work[i] = roster and roster.stale and settle(query(account), prepare_timeout) or promise.resolve();
	end
	return promise.all(work):next(function ()
		local group = existing(topic, side);
		if group then group:outdated(); end
	end);
end

-- Fills in the reply to <prepare/>. 'request' has from, device, side, gid, epoch. 'members' are the accounts after the change.
-- author_for(account) returns who invites this account, or nil if the topic is known to its server. current() returns the topic.
function lib.prepare(node, topic_jid, request, members, author_for, current, reply)
	local side, from, device = request.side or "main", request.from, request.device;
	local p = preparation(node);
	local group = existing(current(), side);
	local function lost_state()
		return group ~= nil and (request.gid ~= group.data.gid or not request.epoch or request.epoch > group.data.epoch
			or not leaf_of(group:group():leaves(), from, device));
	end
	if lost_state() then
		reply.attr.join = "true";
		return promise.resolve(reply);
	end

	local _, _, present = difference(group and group:group():leaves() or {}, members, p, side);
	local results, work = {}, {};
	for i, account in ipairs(members) do
		local own = account == from and not group and device or nil;
		work[i] = settle(refresh(p, topic_jid, side, account, author_for(account), present, own), prepare_timeout):next(function (e)
			results[account] = e;
			p.tried[side.." "..account] = version_of(account);
			if e then
				module:log(type(e) == "table" and e.condition and "debug" or e == "timeout" and "debug" or "error",
					"No KeyPackages of %s for %s: %s", account, topic_jid, type(e) == "table" and e.condition or e);
			end
		end);
	end
	return promise.all(work):next(function ()
		group = existing(current(), side);
		if lost_state() then
			reply.attr.join = "true";
			return reply;
		end
		local roster = roster_of(from);
		if not roster then
			return promise.reject(mail.error("wait", "remote-server-timeout", nil, "The devices of the author are not known"));
		elseif not roster.devices[device] then
			return promise.reject(inactive());
		end
		local plan = { time = now(), account = from, proposals = {} };
		local remove, add, right;
		local function propose(data, err, proposal)
			if not data then error("Could not create a proposal for "..topic_jid..": "..tostring(err)); end
			proposal.data = base64.encode(data);
			table.insert(plan.proposals, proposal);
		end
		if group then
			local d = group.data;
			if request.epoch < d.epoch then
				local commits = group:commits({ attr = { after = int(request.epoch), ["group-id"] = d.gid } });
				-- These are only for devices that join by themselves. The author gets new ones.
				if commits then commits:remove_children("proposals"); end
				if not commits or #commits.tags ~= d.epoch - request.epoch then
					reply.attr.join = "true";
					return reply;
				end
				for _, commit in ipairs(commits.tags) do
					commit = st.clone(commit);
					commit.attr.xmlns = xmlns_mls;
					reply:add_child(commit);
				end
			end
			plan.gid, plan.epoch = d.gid, d.epoch;
			local work_copy = assert(native.open(base64.decode(d.group_info), base64.decode(d.tree)));
			remove, add, right = difference(work_copy:leaves(), members, p, side);
			local private, public = base64.decode(d.private), base64.decode(d.public);
			for _, leaf in ipairs(remove) do
				local data, err = work_copy:propose_remove(leaf.index, private, public);
				propose(data, err, { remove = kp_key(leaf.account, leaf.device) });
			end
			for _, item in ipairs(add) do
				local data, err = work_copy:propose_add(base64.decode(item.kp.data), private, public);
				propose(data, err, { add = item.kp.ref });
			end
		else
			local offer = p.offers[side];
			if not offer then
				local private, public = native.generate_key();
				offer = { gid = base64.encode(random_bytes(24)), private = base64.encode(private), public = base64.encode(public) };
				p.offers[side] = offer;
			end
			plan.gid, plan.epoch = offer.gid, 0;
			local group_jid = side == "main" and topic_jid or topic_jid.."/"..side;
			local extensions = assert(native.parameters(group_jid, base64.decode(offer.public), "group", { group_jid }));
			reply:add_child(st.stanza("parameters", { xmlns = xmlns_mls, suite = ds.suite, ["group-id"] = offer.gid })
				:text_tag("extensions", base64.encode(extensions)));
			_, add, right = difference({}, members, p, side);
			right[from][device] = true;
			for _, item in ipairs(add) do
				if item.account ~= from or item.device ~= device then
					local data, err = native.propose_first_add(base64.decode(offer.gid), base64.decode(item.kp.data), base64.decode(offer.private), base64.decode(offer.public));
					propose(data, err, { add = item.kp.ref });
				end
			end
		end
		for name, old in pairs(p.plans) do
			if old.time < now() - plan_lifetime then p.plans[name] = nil; end
		end
		p.plans[side.." "..kp_key(from, device)] = plan;

		for _, item in ipairs(add) do
			item.kp.given = item.kp.given or {};
			item.kp.given[from], item.kp.account = true, item.account;
		end
		if plan.proposals[1] then
			local el = st.stanza("proposals", { xmlns = xmlns_mls, epoch = int(plan.epoch) });
			for _, proposal in ipairs(plan.proposals) do el:text_tag("proposal", proposal.data); end
			local text = tostring(el);
			local file = #text > inline_limit and ds.put_blob("proposals", base64.encode(text));
			if file and file.attr.url then
				reply:tag("proposals-file", { url = file.attr.url, size = file.attr.size, sha256 = file.attr.sha256 }):up();
			else
				reply:add_child(el);
			end
		end
		for _, item in ipairs(add) do right[item.account][item.device] = true; end
		for _, account in ipairs(members) do
			local e = results[account];
			if type(e) == "table" and refusals[e.condition] and author_for(account) then
				reply:tag("refused", { jid = account }):up();
			elseif not next(right[account]) then
				reply:tag("no-device", { jid = account }):up();
			end
		end
		return reply;
	end);
end

-- Sending ------------------------------------------------------------------------------------

-- Reads what a <post/> contains for the MLS group. Promise of { create, commit = { epoch, handshake, group_info, welcome } }, in bytes
function lib.read_post(el)
	local create, commit = el:get_child("create", xmlns_mls), el:get_child("commit", xmlns_mls);
	local request = {};
	local work = promise.resolve();
	local function get(parent, name, into, key, required)
		work = work:next(function () return ds.get_blob(parent, name); end):next(function (data)
			if required and not data then return promise.reject(mail.bad("<"..name.."/> is missing")); end
			into[key] = data;
		end);
	end
	if create then get(create, "group-info", request, "create", true); end
	if commit then
		request.commit = { epoch = tonumber(commit.attr.epoch) };
		get(commit, "handshake", request.commit, "handshake", true);
		get(commit, "group-info", request.commit, "group_info", true);
		get(commit, "welcome-message", request.commit, "welcome");
	end
	return work:next(function () return request; end);
end

-- Checks the MLS part of a <post/>, without changing anything but the preparation. Fails if the letter can't be accepted.
-- Returns what apply() and contents() need.
function lib.check(topic, node, topic_jid, request, members)
	local side, from = request.side or "main", request.from;
	local p, group = preparation(node), existing(topic, side);
	local d = group and group.data;
	local offer = p.offers[side];
	local state, handle, result, covered = {}, nil, nil, {};
	local own = roster_of(from);

	if request.mls.create then
		if d then error(stale(d)); end
		if not offer or offer.gid ~= request.gid then error(pending()); end
		local err;
		handle, err = native.open(request.mls.create, nil);
		if not handle then error(mail.bad(err)); end
		local leaves = handle:leaves();
		local group_jid = side == "main" and topic_jid or topic_jid.."/"..side;
		if handle:epoch() ~= 0 or #leaves ~= 1 or handle:suite() ~= ds.suite or base64.encode(handle:group_id()) ~= offer.gid
		or handle:extensions() ~= native.parameters(group_jid, base64.decode(offer.public), "group", { group_jid }) then
			error(mail.bad("GroupInfo does not follow the parameters"));
		end
		if leaves[1].account ~= from then error(mail.error("auth", "forbidden", nil, "Leaf belongs to another account")); end
		if not own or own.devices[leaves[1].device] ~= base64.encode(leaves[1].signature_key) then error(inactive()); end
		state = { gid = offer.gid, epoch = 0, private = offer.private, public = offer.public };
		state.group_info, state.tree = base64.encode(request.mls.create), base64.encode(handle:tree());
	elseif not d then
		error(pending());
	else
		if request.gid ~= d.gid then error(stale(d)); end
		state = { gid = d.gid, epoch = d.epoch };
		-- A commit is tried on a copy, so that nothing has happened if the letter is refused
		handle = request.mls.commit and assert(native.open(base64.decode(d.group_info), base64.decode(d.tree))) or group:group();
	end
	local before = d or state;

	local commit = request.mls.commit;
	if commit then
		if commit.epoch ~= before.epoch then error(stale(before)); end
		local proposals = {};
		for _, plan in pairs(p.plans) do
			if plan.account == from and plan.gid == state.gid and plan.epoch == before.epoch and plan.time > now() - plan_lifetime then
				for _, proposal in ipairs(plan.proposals) do
					if not proposals[proposal.data] then
						proposals[proposal.data] = true;
						proposals[#proposals+1] = proposal;
						assert(handle:add_pending(base64.decode(proposal.data)));
					end
				end
			end
		end
		local err;
		-- Whether it has everything that it should is checked below, by its result
		result, err = handle:commit(commit.handshake, commit.group_info, commit.welcome, {}, {});
		if not result then
			module:log("debug", "Refused a commit of %s in %s: %s", from, topic_jid, err);
			-- It refers to proposals that are too old, or that were lost with a restart
			error(err:find("MissingProposal") and pending() or invalid(err));
		end
		if result.external or result.committer.account ~= from then error(invalid("Not from a device of the author in this group")); end
		if not own or own.devices[result.committer.device] ~= base64.encode(result.committer.signature_key) then error(inactive()); end
		local done = {};
		for _, a in ipairs(result.added) do done["add "..base64.encode(a.ref)] = true; end
		for _, r in ipairs(result.removed) do done["remove "..kp_key(r.account, r.device)] = true; end
		for _, proposal in ipairs(proposals) do
			if proposal.add and done["add "..proposal.add] or proposal.remove and done["remove "..proposal.remove] then
				covered[#covered+1] = proposal.data;
			end
		end
		state.epoch, state.group_info, state.tree = handle:epoch(), base64.encode(commit.group_info), base64.encode(handle:tree());
	end
	if request.epoch ~= state.epoch then error(stale(before)); end

	-- Exactly the members' devices, as far as they can be added
	local leaves = handle:leaves();
	local remove, add, right = difference(leaves, members, p, side);
	local tried = {};
	for _, account in ipairs(members) do
		tried[account] = p.tried[side.." "..account] or d and d.tried and d.tried[account];
		local roster = roster_of(account);
		local missing = not roster or roster.stale or not next(right[account]);
		for device in pairs(roster and roster.devices or {}) do missing = missing or not right[account][device]; end
		if missing and tried[account] ~= version_of(account) then error(pending()); end
	end
	local author = leaf_of(leaves, from);
	if remove[1] or add[1] or not author then error(pending()); end

	return {
		side = side, state = state, handle = handle, created = request.mls.create ~= nil, result = result, tried = tried;
		identity = base64.encode(author.identity_key), ended = before.epoch, proposals = covered, commit = commit;
	};
end

-- Puts everything that has happened to the MLS group since the last letter into what is held for the next one.
-- 'outcome' comes from check(). Records without a letter don't name a group, so they contain nothing of this.
function lib.contents(topic, side, held, outcome)
	local list = {};
	held.group = list;
	local function commit(...) list[#list+1] = mail.hold_commit(held, ...); end
	local d = lib.group(topic, side).data;
	if not outcome.created then
		for _, unsent in ipairs(d.unsent or {}) do commit(unsent.epoch, unsent.proposals, base64.decode(unsent.handshake)); end
	end
	d.unsent = nil;
	local result = outcome.result;
	if not result then return; end
	-- Nobody else was in a group that begins with this letter
	if not outcome.created then commit(outcome.ended, outcome.proposals, outcome.commit.handshake); end
	local by_account, order = {}, {};
	for _, a in ipairs(result.added) do
		if not by_account[a.account] then
			by_account[a.account] = { refs = {}, devices = {} };
			order[#order+1] = a.account;
		end
		table.insert(by_account[a.account].refs, a.ref);
		table.insert(by_account[a.account].devices, a.device);
	end
	if not order[1] then return; end
	for _, account in ipairs(order) do
		local welcome = mail.hold(held, assert(native.split_welcome(outcome.commit.welcome, by_account[account].refs)));
		local tree = mail.hold(held, base64.decode(outcome.state.tree));
		welcome.element, tree.element = "welcome-message", "tree";
		list[#list+1] = { name = "welcome", account = account, epoch = outcome.state.epoch, devices = by_account[account].devices, objects = { welcome, tree } };
	end
end

-- Makes the outcome of check() the state of the group. The topic has to be saved afterwards.
function lib.apply(topic, outcome)
	local side = outcome.side;
	local group, p = lib.group(topic, side), preparation(topic.node);
	local d = group.data;
	d.tried = outcome.tried;
	if not outcome.created and not outcome.result then return; end
	for name, value in pairs(outcome.state) do d[name] = value; end
	d.epoch_started, d.previous_ok, d.proposals, d.kps = now(), false, {}, {};
	group.handle = outcome.handle;
	if outcome.created then
		p.offers[side] = nil;
	else
		base.log_commit(group, outcome.ended, outcome.proposals, base64.encode(outcome.commit.handshake));
	end
	for _, a in ipairs(outcome.result and outcome.result.added or {}) do p.kps[side.." "..kp_key(a.account, a.device)] = nil; end
	for name, plan in pairs(p.plans) do
		if plan.gid == d.gid then p.plans[name] = nil; end
	end
end

-- After a letter with a commit was refused. Its Welcome may contain any KeyPackage that the author was
-- given for this thread, so none of them is used again, not even by others who were given the same.
function lib.refused(node, side, author)
	local p, used = preparation(node), {};
	for name, kp in pairs(p.kps) do
		if name:sub(1, #side + 1) == side.." " and kp.given and kp.given[author] then
			used[kp.ref], p.kps[name] = true, nil;
			p.tried[side.." "..kp.account] = "used"; -- no version, so nothing is accepted before the next preparation
		end
	end
	for name, plan in pairs(p.plans) do
		for _, proposal in ipairs(plan.proposals) do
			if proposal.add and used[proposal.add] then p.plans[name] = nil; end
		end
	end
end

-- After a delivery, so that somebody whose server couldn't be asked before is added with the next letter
function lib.reached(topic, side, account)
	local roster = roster_of(account);
	if roster and roster.registered and not roster.stale then return; end
	local d = topic.data.threads[side].mls;
	if d and d.tried then d.tried[account] = nil; end
	preparation(topic.node).tried[side.." "..account] = nil;
end

-- Regular work: ends groups that aren't needed at the moment, and drops old commits
function lib.tidy(topic)
	local ended = topic.data.threads.main.ended;
	for side, thread in pairs(topic.data.threads) do
		if thread.mls and thread.mls.gid then
			if now() - thread.received > (ended and math.min(ended_days, quiet_days) or quiet_days) * 86400 then
				lib.discard(topic, side);
			else
				lib.group(topic, side):expire();
			end
		end
	end
end

return lib;
