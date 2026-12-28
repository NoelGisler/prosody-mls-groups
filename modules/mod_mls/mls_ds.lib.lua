-- The Delivery Service of "MLS End-to-End Encryption", section 9.
-- Used by mod_mls for one-on-one chats, by mod_group_service for spaces and private channels,
-- and by mod_mail_service for topics, which replaces some of the methods.
-- luacheck: globals module prosody

local st = require "util.stanza";
local promise = require "util.promise";
local throttle = require "util.throttle";
local base64 = require "util.encodings".base64;
local new_id = require "util.id".medium;
local long_id = require "util.id".long;
local random_bytes = require "util.random".bytes;
local now = os.time;

local xmlns_mls = "urn:xmpp:mls:0";
local suite = "0x0001";

local max_pending_adds = 100;
local commit_grace = 10; -- seconds in which a commit may lack a new proposal
local message_grace = 30; -- seconds in which the previous epoch is accepted
local inline_limit = module:get_option_number("mls_inline_limit", 65536);
local max_blob = module:get_option_number("mls_max_blob_size", 4 * 1024 * 1024);
local external_commits_per_hour = module:get_option_number("mls_external_commits_per_hour", 6);
local commit_retention = module:get_option_number("mls_commit_retention_days", 90) * 86400;
local iq_timeout = module:get_option_number("mls_iq_timeout", 30);

local lib = { xmlns = xmlns_mls, suite = suite };

-- The native library -------------------------------------------------------

local function load_native()
	local path = module:get_option_string("mls_native_library");
	if path then
		local open, err = package.loadlib(path, "luaopen_xmpp_mls");
		if not open then error("Could not load "..path..": "..tostring(err)); end
		return open();
	end
	local ok, native = pcall(require, "xmpp_mls");
	if ok then return native; end
	error("The native library xmpp_mls was not found. Set mls_native_library to the path of xmpp_mls.so. ("..tostring(native)..")");
end

local native = load_native();
lib.native = native;

-- Errors -------------------------------------------------------------------

-- Promises in this file are rejected with these tables
function lib.error(err_type, condition, app, attr, text)
	return { type = err_type, condition = condition, app = app, attr = attr, text = text };
end
local mkerr = lib.error;

function lib.send_error(origin, stanza, e)
	if type(e) ~= "table" or not e.condition then
		module:log("error", "Unexpected error: %s", e);
		e = mkerr("wait", "internal-server-error");
	end
	local text = type(e.text) == "string" and e.text or nil;
	local reply = st.error_reply(stanza, e.type or "cancel", e.condition, text);
	if e.app then
		local attr = { xmlns = xmlns_mls };
		for k, v in pairs(e.attr or {}) do attr[k] = v; end
		reply:tag(e.app, attr):up();
	end
	origin.send(reply);
	return true;
end

-- module:send_iq, but a reply from a local host that is an error also rejects
function lib.send_iq(iq, timeout)
	return module:send_iq(iq, nil, timeout):next(function (event)
		local reply = event.stanza;
		if reply.attr.type ~= "error" then return reply; end
		local err_type, condition, text = reply:get_error();
		return promise.reject(mkerr(err_type, condition, nil, nil, text));
	end);
end

-- Wraps the handler of an iq so that a failure is logged and answered
function lib.guard(handler)
	return function (event)
		local ok, result = xpcall(handler, function (e)
			return type(e) == "table" and e or debug.traceback(tostring(e), 2);
		end, event);
		if ok then return result; end
		return lib.send_error(event.origin, event.stanza, result);
	end;
end

local function invalid_commit(text) return mkerr("cancel", "bad-request", "invalid-commit", nil, text); end
local function stale(d) return mkerr("wait", "conflict", "stale-epoch", { epoch = ("%d"):format(d.epoch), ["group-id"] = d.gid }); end
local function no_group() return mkerr("cancel", "item-not-found"); end

-- Large binary data (section 6) ---------------------------------------------

local blobs = module:open_store("mls_blobs");
local blob_lifetime = module:get_option_number("mls_blob_lifetime_days", 30) * 86400;
local base_url;

-- A user host and components can share one HTTP host, as in Prosody's Docker image, so they need different paths
function lib.serve_blobs(path)
	module:depends("http");
	module:provides("http", {
		name = "mls";
		default_path = path;
		route = {
			["GET /*"] = function (event, token)
				local blob = token:match("^[%w_-]+$") and blobs:get(token);
				if not blob or blob.expires < now() then return 404; end
				event.response.headers.content_type = "application/octet-stream";
				return base64.decode(blob.data);
			end;
		};
	});
	base_url = module:http_url("mls", path);
	if not base_url or not base_url:match("^https://") then
		module:log("warn", "No HTTPS URL for this host, large MLS objects will be sent inside of stanzas. Set http_external_url.");
		base_url = nil;
	elseif base_url:match("^https://([^/:]+)") ~= module:get_option_string("http_host", module.host) then
		-- Prosody picks the host by name, so a URL inherited from the global section usually leads to the wrong one
		module:log("warn", "Large MLS objects of %s are offered at %s. Unless a proxy maps that to this host, set http_external_url for this host.", module.host, base_url);
	end
	module:daily("Remove expired MLS objects", function ()
		local expired = {};
		for token in blobs:users() do
			local blob = blobs:get(token);
			if blob and blob.expires < now() then expired[#expired+1] = token; end
		end
		for _, token in ipairs(expired) do blobs:set(token, nil); end
	end);
end

-- Element with the data inside, or a reference if it is large
local function put_blob(name, data)
	if base_url and #data > inline_limit then
		local raw = base64.decode(data);
		local token = long_id()..long_id();
		if blobs:set(token, { data = data, expires = now() + blob_lifetime }) then
			return st.stanza(name, {
				xmlns = xmlns_mls;
				url = base_url:gsub("/*$", "/")..token;
				size = ("%d"):format(#raw);
				sha256 = base64.encode(native.sha256(raw));
			});
		end
	end
	return st.stanza(name, { xmlns = xmlns_mls }):text(data);
end

local function fetch(url, size, sha256)
	return promise.new(function (resolve, reject)
		local host = url:match("^https://([^/:@%s]+)[:/]") or "";
		size = tonumber(size);
		-- Only names, so that a client can't make us connect to an address of its choice that easily
		if not host:match("%.%a[%w-]*$") or host:match("%.local$") or host:match("%.localdomain$") then
			return reject(mkerr("modify", "not-acceptable", nil, nil, "Unsupported URL"));
		elseif not size or size > max_blob or not sha256 then
			return reject(mkerr("modify", "not-acceptable", nil, nil, "Object is too large or its size or hash is missing"));
		end
		require "net.http".request(url, { suppress_url = true }, function (body, code)
			if code ~= 200 or #body ~= size or base64.encode(native.sha256(body)) ~= sha256 then
				return reject(mkerr("modify", "not-acceptable", nil, nil, "The referenced object could not be retrieved"));
			end
			resolve(body);
		end);
	end);
end

-- Promise of the binary data in an element
local function get_blob(parent, name)
	local el = parent:get_child(name);
	if not el then return promise.resolve(nil); end
	if el.attr.url then return fetch(el.attr.url, el.attr.size, el.attr.sha256); end
	local data = base64.decode((el:get_text() or ""):gsub("%s+", "") );
	if not data or #data == 0 then
		return promise.reject(mkerr("modify", "bad-request", nil, nil, "Invalid Base64 in "..name));
	elseif #data > max_blob then
		return promise.reject(mkerr("modify", "not-acceptable", nil, nil, name.." is too large"));
	end
	return promise.resolve(data);
end
lib.get_blob, lib.put_blob = get_blob, put_blob;

-- Conversations --------------------------------------------------------------

local commit_log = module:open_store("mls_commits", "archive");

local conv = {};
local conv_mt = { __index = conv };

-- opts:
--   key          name in storage
--   jid          address of the Delivery Service: a bare JID, or that of a private channel
--   from         bare JID that requests to account servers come from, if not 'jid'
--   announced(account)  optional: whether the account's server already announces
--                changed devices because of another conversation at the same address
--   kind         "direct" or "group"
--   data         stored state or nil
--   save_state(data)
--   peer(jid)    for one-on-one chats: the other account from the point of view of 'jid'
--   accounts()   array of the bare JIDs that belong to the conversation
--   emit(build, accounts, kind, actor)  sends one message with the elements
--                that build(with) returns; accounts is nil for everybody
--   external_only  optional: other commits than external ones are not accepted as requests
function lib.new(opts)
	local self = setmetatable(opts, conv_mt);
	self.data = self.data or {};
	self.external = {};
	return self;
end

function conv:save() return self.save_state(self.data); end

function conv:exists() return self.data.gid ~= nil; end

-- Whether an attribute 'group-id' names the current MLS group
function conv:is_current(group_id)
	local id = base64.decode((group_id:gsub("%s+", "")));
	return self:exists() and id ~= nil and base64.encode(id) == self.data.gid;
end

function conv:has(account)
	for _, a in ipairs(self.accounts()) do
		if a == account then return true; end
	end
	return false;
end

-- The native object, rebuilt from storage when necessary
function conv:group()
	local d = self.data;
	if not d.gid then return nil; end
	if self.handle and self.handle:epoch() then return self.handle; end
	local group, err = native.open(base64.decode(d.group_info), base64.decode(d.tree));
	if not group then
		module:log("error", "Stored MLS group of %s is damaged: %s", self.key, err);
		return nil;
	end
	local pending = {};
	for _, p in ipairs(d.proposals) do
		local ref, perr = group:add_pending(base64.decode(p.data));
		if ref then
			pending[#pending+1] = p;
		else
			module:log("warn", "Dropping stored proposal of %s: %s", self.key, perr);
		end
	end
	d.proposals = pending;
	self.handle = group;
	return group;
end

function conv:iq(to, iq_type, child)
	local iq = st.iq({ type = iq_type, from = self.from or self.jid, to = to, id = new_id() }):add_child(child);
	return lib.send_iq(iq, iq_timeout);
end

-- Learns the active devices of an account from its server
function conv:query_devices(account)
	return self:iq(account, "get", st.stanza("devices", { xmlns = xmlns_mls })):next(function (reply)
		local list = reply:get_child("devices", xmlns_mls);
		local known = { devices = {} };
		if list and list.attr["identity-key"] then
			known.identity = list.attr["identity-key"];
			for device in list:childtags("device") do
				local cert = native.certificate(base64.decode(device:get_child_text("certificate") or "") or "");
				if cert and cert.account == account and cert.device == device.attr.id
				and base64.encode(cert.identity_key) == known.identity
				and (device.attr.status or "active") == "active" then
					known.devices[cert.device] = base64.encode(cert.signature_key);
				end
			end
		end
		self.data.roster = self.data.roster or {};
		self.data.roster[account] = known;
		return known;
	end);
end

local function kp_key(account, device) return account.." "..device; end
lib.kp_key = kp_key;

-- The usable KeyPackages in the reply to a claim, by device
function lib.read_claimed(claimed, account, identity)
	local list = {};
	for device in claimed:childtags("device") do
		local data = device:get_child_text("key-package");
		local kp, err;
		if data then kp, err = native.key_package(base64.decode(data) or ""); end
		if kp and kp.account == account and kp.device == device.attr.id and kp.suite == suite
		and base64.encode(kp.identity_key) == identity then
			list[kp.device] = { data = data, identity = identity, key = base64.encode(kp.signature_key), not_after = kp.not_after, ref = base64.encode(kp.ref) };
		elseif data then
			module:log("warn", "Unusable KeyPackage for %s/%s: %s", account, device.attr.id, err or "wrong device");
		end
	end
	return list;
end

-- Updates what is known about an account and claims the KeyPackages for
-- devices that have to be added. Never rejects.
function conv:refresh(account)
	return self:query_devices(account):next(function (known)
		local d = self.data;
		local group = self:group();
		if not group then return; end
		d.kps, d.claimed = d.kps or {}, d.claimed or {};
		-- A device that comes back may have lost the keys for what was claimed before
		for key in pairs(d.kps) do
			local owner, device = key:match("^(.*) ([^ ]*)$");
			if owner == account and not known.devices[device] then d.kps[key] = nil; end
		end
		local present = {};
		for _, leaf in ipairs(group:leaves()) do
			if leaf.account == account then present[leaf.device] = base64.encode(leaf.signature_key); end
		end
		local claim, n = st.stanza("claim", { xmlns = xmlns_mls, suite = suite, with = self.peer and self.peer(account) }), 0;
		for device, key in pairs(known.devices) do
			local kp = d.kps[kp_key(account, device)];
			if present[device] ~= key and not (kp and kp.identity == known.identity and kp.not_after > now()) then
				claim:tag("device", { id = device }):up();
				n = n + 1;
			end
		end
		-- The first claim also makes the account's server announce changes to us
		if n == 0 and (d.claimed[account] or self.announced and self.announced(account)) then return; end
		return self:iq(account, "set", claim):next(function (reply)
			d.kps, d.claimed = d.kps or {}, d.claimed or {};
			d.claimed[account] = true;
			local claimed = reply:get_child("claimed", xmlns_mls);
			if not claimed then return; end
			for device, kp in pairs(lib.read_claimed(claimed, account, known.identity)) do d.kps[kp_key(account, device)] = kp; end
		end);
	end):next(nil, function (e)
		module:log("info", "Could not refresh the devices of %s for %s: %s", account, self.key, type(e) == "table" and e.condition or e);
	end);
end

function conv:refresh_all()
	local list = {};
	for i, account in ipairs(self.accounts()) do list[i] = self:refresh(account); end
	return promise.all_settled(list);
end

-- Issues the proposals that are missing. Returns them, and does not send them.
-- The second result is true if nobody is left who could commit them. The group is
-- then discarded, unless the caller wants to do that.
function conv:sync(keep)
	local d = self.data;
	local group = self:group();
	if not group then return {}; end
	local roster = d.roster or {};
	d.kps = d.kps or {};

	local member = {};
	for _, account in ipairs(self.accounts()) do member[account] = true; end
	local pending_remove, pending_add, n_adds = {}, {}, 0;
	local added_identity = {};
	for _, p in ipairs(d.proposals) do
		if p.leaf then
			pending_remove[p.leaf] = true;
		else
			pending_add[kp_key(p.account, p.device)] = true;
			added_identity[p.account] = p.identity;
			n_adds = n_adds + 1;
		end
	end

	local present, remove, staying = {}, {}, 0;
	for _, leaf in ipairs(group:leaves()) do
		local known = roster[leaf.account];
		local wanted = member[leaf.account] and (not known or (known.identity == base64.encode(leaf.identity_key)
			and known.devices[leaf.device] == base64.encode(leaf.signature_key)));
		if wanted and not pending_remove[leaf.index] then
			staying = staying + 1;
			present[kp_key(leaf.account, leaf.device)] = true;
		elseif not wanted and not pending_remove[leaf.index] then
			remove[#remove+1] = leaf;
		end
	end
	if staying == 0 then
		if not keep then self:reset(); end
		return {}, true;
	end

	local private, public = base64.decode(d.private), base64.decode(d.public);
	local new = {};
	local function record(proposal, data, ref)
		if not data then
			module:log("warn", "Could not create a proposal for %s: %s", self.key, ref);
			return;
		end
		proposal.data, proposal.ref, proposal.time = base64.encode(data), base64.encode(ref), now();
		table.insert(d.proposals, proposal);
		table.insert(new, proposal);
	end
	for _, leaf in ipairs(remove) do
		record({ leaf = leaf.index, account = leaf.account, device = leaf.device },
			group:propose_remove(leaf.index, private, public));
	end
	for account in pairs(member) do
		local known = roster[account];
		-- A pending Add can't be withdrawn. If it has an old identity key, a commit with an Add
		-- for the new one as well would be invalid, so that has to wait for the next epoch.
		local blocked = known and added_identity[account] and added_identity[account] ~= known.identity;
		for device in pairs(known and not blocked and known.devices or {}) do
			local key = kp_key(account, device);
			local kp = d.kps[key];
			if kp and not present[key] and not pending_add[key] and n_adds < max_pending_adds
			and kp.identity == known.identity and kp.not_after > now() then
				n_adds = n_adds + 1;
				record({ account = account, device = device, identity = kp.identity, kp = kp.ref },
					group:propose_add(base64.decode(kp.data), private, public));
			end
		end
	end
	return new;
end

function conv:proposals_element(list, with)
	local el = st.stanza("proposals", { xmlns = xmlns_mls, with = with, epoch = ("%d"):format(self.data.epoch) });
	for _, p in ipairs(list) do el:text_tag("proposal", p.data); end
	return el;
end

-- All that are pending, or nil if there are none
function conv:pending_element(with)
	if #self.data.proposals > 0 then return self:proposals_element(self.data.proposals, with); end
end

-- Issues missing proposals and sends them to everybody
function conv:sync_and_emit()
	local new, discarded = self:sync();
	if discarded then return; end
	if #new > 0 then
		self.emit(function (with) return self:proposals_element(new, with); end, nil, "proposals");
	end
	self:save();
end

-- <devices-changed/>, or a change of membership
function conv:devices_changed(account)
	if not self:exists() then return promise.resolve(); end
	return self:refresh(account):next(function () self:sync_and_emit(); end):next(nil, function (e)
		module:log("error", "Updating %s failed: %s", self.key, e);
	end);
end

-- An account that has left. Returns whether its server announces changed devices to us
-- because of this conversation.
function conv:forget(account)
	local d = self.data;
	local claimed = d.claimed ~= nil and d.claimed[account] == true;
	if claimed then d.claimed[account] = nil; end
	if d.roster then d.roster[account] = nil; end
	for key in pairs(d.kps or {}) do
		if key:sub(1, #account + 1) == account.." " then d.kps[key] = nil; end
	end
	return claimed;
end

-- Ends the announcements of changed devices, for all conversations at our address
function conv:release(account)
	self:iq(account, "set", st.stanza("release", { xmlns = xmlns_mls })):next(nil, function () end);
end

-- Requests -------------------------------------------------------------------

function conv:expected_extensions()
	return assert(native.parameters(self.jid, base64.decode(self.data.public), self.kind, self.addresses()));
end

function conv:parameters(with)
	local d = self.data;
	if d.gid then return nil, mkerr("cancel", "conflict"); end
	if not d.private then
		local private, public = native.generate_key();
		d.private, d.public = base64.encode(private), base64.encode(public);
	end
	if not d.offer then
		d.offer = base64.encode(random_bytes(24));
		self:save();
	end
	return st.stanza("parameters", { xmlns = xmlns_mls, with = with, suite = suite, ["group-id"] = d.offer })
		:text_tag("extensions", base64.encode(self:expected_extensions()));
end

function conv:create(from, request)
	local d = self.data;
	return get_blob(request, "group-info"):next(function (gi)
		if not gi then return promise.reject(mkerr("modify", "bad-request")); end
		if d.gid then return promise.reject(mkerr("cancel", "conflict")); end
		if not d.offer then return promise.reject(mkerr("modify", "unexpected-request", nil, nil, "Request parameters first")); end
		local group, err = native.open(gi, nil);
		if not group then return promise.reject(mkerr("modify", "bad-request", nil, nil, err)); end
		local leaves = group:leaves();
		if group:epoch() ~= 0 or #leaves ~= 1 or group:suite() ~= suite
		or base64.encode(group:group_id()) ~= d.offer or group:extensions() ~= self:expected_extensions() then
			return promise.reject(mkerr("modify", "bad-request", nil, nil, "GroupInfo does not follow the parameters"));
		end
		local leaf = leaves[1];
		if leaf.account ~= from then
			return promise.reject(mkerr("auth", "forbidden", nil, nil, "Leaf belongs to another account"));
		end
		return self:query_devices(from):next(function (known)
			if known.devices[leaf.device] ~= base64.encode(leaf.signature_key) then
				return promise.reject(mkerr("auth", "forbidden", "inactive-device"));
			elseif d.gid then -- somebody was faster
				return promise.reject(mkerr("cancel", "conflict"));
			end
			d.gid, d.offer = d.offer, nil;
			d.epoch, d.epoch_started, d.previous_ok = 0, now(), false;
			d.group_info, d.tree = base64.encode(gi), base64.encode(group:tree());
			d.proposals, d.kps = {}, {};
			self.handle = group;
			self:save();
			return self:refresh_all():next(function ()
				if not self:exists() then return promise.reject(mkerr("wait", "conflict")); end
				self:sync();
				self:save();
				return self.data.proposals;
			end);
		end);
	end);
end

-- accepted(epoch, proposals) is called before anything is sent to the conversation;
-- 'proposals' is the element with those for the new epoch, or nil
function conv:commit(from, request, accepted)
	local d = self.data;
	local epoch = tonumber(request.attr.epoch);
	local handshake, group_info, welcome, info, group_id;

	local function check_epoch()
		if not self:exists() then return no_group(); end
		if group_id ~= d.gid or epoch ~= d.epoch then return stale(d); end
	end

	return get_blob(request, "handshake"):next(function (data)
		handshake = data;
		return get_blob(request, "group-info");
	end):next(function (data)
		group_info = data;
		return get_blob(request, "welcome-message");
	end):next(function (data)
		welcome = data;
		if not epoch or not handshake or not group_info then return promise.reject(mkerr("modify", "bad-request")); end
		local id, id_err = native.handshake_group(handshake);
		if not id then return promise.reject(invalid_commit(id_err)); end
		group_id = base64.encode(id);
		local e = check_epoch();
		if e then return promise.reject(e); end
		local group = self:group();
		if not group then return promise.reject(mkerr("wait", "internal-server-error")); end
		local err;
		info, err = group:inspect(handshake);
		if not info then return promise.reject(invalid_commit(err)); end
		local committer = info.committer;
		if committer.account ~= from then
			return promise.reject(invalid_commit("The leaf belongs to another account"));
		end
		if not info.external then
			for _, p in ipairs(d.proposals) do
				if p.leaf and p.account == from and p.device == committer.device then
					return promise.reject(mkerr("auth", "forbidden", "inactive-device"));
				end
			end
			if self.external_only then return promise.reject(mkerr("cancel", "not-allowed", nil, nil, "Commits belong to a letter here")); end
			return;
		end
		local key = kp_key(from, committer.device);
		self.external[key] = self.external[key] or throttle.create(external_commits_per_hour, 3600);
		if not self.external[key]:peek() then
			return promise.reject(mkerr("wait", "resource-constraint", nil, nil, "Too many external commits"));
		end
		return self:query_devices(from):next(function (known)
			if known.devices[committer.device] ~= base64.encode(committer.signature_key)
			or known.identity ~= base64.encode(committer.identity_key) then
				return promise.reject(mkerr("auth", "forbidden", "inactive-device"));
			end
			if not self:has(from) then return promise.reject(mkerr("auth", "forbidden")); end
			self.external[key]:poll(1);
		end);
	end):next(function ()
		local e = check_epoch(); -- may have changed in the meantime
		if e then return promise.reject(e); end
		local pending, optional = {}, {};
		for _, p in ipairs(d.proposals) do
			local ref = base64.decode(p.ref);
			pending[#pending+1] = ref;
			if p.time > now() - commit_grace then optional[#optional+1] = ref; end
		end
		local group = self:group();
		local result, err = group:commit(handshake, group_info, welcome, pending, optional);
		if not result then
			if not group:epoch() then self.handle = nil; end
			if err == "proposals-pending" then
				return promise.reject(mkerr("wait", "conflict", "proposals-pending"));
			end
			return promise.reject(invalid_commit(err));
		end
		return self:committed(result, handshake, group_info, welcome, accepted);
	end);
end

-- Keeps a commit for those who lack it
function conv:log_commit(ended, proposals, handshake)
	local with = ("%d"):format(ended);
	local entry = st.stanza("commit", { epoch = with });
	for _, p in ipairs(proposals) do entry:text_tag("proposal", p); end
	entry:text_tag("handshake", handshake);
	-- One that is there already was logged before a crash or an error that undid it
	for _ in commit_log:find(self.key, { with = with, limit = 1 }) or function () end do
		commit_log:delete(self.key, { with = with });
		break;
	end
	local ok, err = commit_log:append(self.key, nil, entry, now(), with);
	if not ok and err == "quota-limit" then
		commit_log:delete(self.key, { truncate = 1000 });
		ok, err = commit_log:append(self.key, nil, entry, now(), with);
	end
	if not ok then module:log("error", "Could not store commit of %s: %s", self.key, err); end
end

function conv:committed(result, handshake, group_info, welcome, accepted)
	local d = self.data;
	local group = self.handle;
	local ended = d.epoch;

	-- With the proposals it refers to, or that an external commit has ended
	local covered, proposals = {}, {};
	for _, a in ipairs(result.added) do covered["a"..kp_key(a.account, a.device)] = true; end
	for _, r in ipairs(result.removed) do covered["r"..kp_key(r.account, r.device)] = true; end
	for _, p in ipairs(d.proposals) do
		if result.external or covered[(p.leaf and "r" or "a")..kp_key(p.account, p.device)] then proposals[#proposals+1] = p.data; end
	end
	self:log_commit(ended, proposals, base64.encode(handshake));

	d.epoch, d.epoch_started = group:epoch(), now();
	d.previous_ok = #result.removed == 0;
	d.group_info, d.tree = base64.encode(group_info), base64.encode(group:tree());
	d.proposals = {};
	d.kps[kp_key(result.committer.account, result.committer.device)] = nil;
	for _, a in ipairs(result.added) do d.kps[kp_key(a.account, a.device)] = nil; end
	-- What was not part of the commit, or is a consequence of it. Stored together with the
	-- new epoch, so that no message can come in between.
	local _, abandoned = self:sync(true);
	local leaving = {};
	for _, p in ipairs(d.proposals) do
		if p.leaf then leaving[kp_key(p.account, p.device)] = true; end
	end
	self:save();
	-- Nobody gets to see the new epoch without the proposals that belong to it
	accepted(d.epoch, self:pending_element());

	local commit = put_blob("handshake", base64.encode(handshake));
	self.emit(function (with)
		return st.stanza("commit", { xmlns = xmlns_mls, with = with, epoch = ("%d"):format(ended) })
			:add_child(st.clone(commit)), self:pending_element(with);
	end, nil, "commit", result.committer.account);

	if #result.added > 0 and not abandoned then
		local by_account, order = {}, {};
		for _, a in ipairs(result.added) do
			-- A device whose Add became obsolete must not get to read anything
			if self:has(a.account) and not leaving[kp_key(a.account, a.device)] then
				if not by_account[a.account] then
					by_account[a.account] = { refs = {}, devices = {} };
					order[#order+1] = a.account;
				end
				table.insert(by_account[a.account].refs, a.ref);
				table.insert(by_account[a.account].devices, a.device);
			end
		end
		local tree = put_blob("tree", d.tree);
		for _, account in ipairs(order) do
			local part = native.split_welcome(welcome, by_account[account].refs);
			self.emit(function (with)
				local el = st.stanza("welcome", { xmlns = xmlns_mls, with = with, epoch = ("%d"):format(d.epoch) });
				for _, device in ipairs(by_account[account].devices) do el:tag("device", { id = device }):up(); end
				return el:add_child(put_blob("welcome-message", base64.encode(part))):add_child(st.clone(tree)), self:pending_element(with);
			end, { account }, "welcome");
		end
	end
	if abandoned then self:reset(); end
end

function conv:state(with)
	local d = self.data;
	if not d.gid then return nil, no_group(); end
	local state = st.stanza("state", { xmlns = xmlns_mls, with = with, epoch = ("%d"):format(d.epoch) })
		:add_child(put_blob("group-info", d.group_info))
		:add_child(put_blob("tree", d.tree));
	local pending = self:pending_element();
	if pending then state:add_child(pending); end
	return state;
end

function conv:commits(request, with)
	local d = self.data;
	local after = tonumber(request.attr.after);
	local group_id = request.attr["group-id"];
	if not after or after < 0 or not group_id then
		return nil, mkerr("modify", "bad-request", nil, nil, "Missing or invalid 'after' or 'group-id'");
	end
	if not self:is_current(group_id) then return nil, no_group(); end
	if after > d.epoch then return nil, mkerr("modify", "bad-request"); end
	local reply = st.stanza("commits", { xmlns = xmlns_mls, with = with, epoch = ("%d"):format(d.epoch) });
	local pending = self:pending_element();
	if after == d.epoch then
		if pending then reply:add_child(pending); end
		return reply;
	end
	local first;
	for id in commit_log:find(self.key, { with = ("%d"):format(after), limit = 1 }) or function () end do first = id; end
	if not first then return nil, no_group(); end
	local size, expected = 0, after;
	local function add(entry)
		if tonumber(entry.attr.epoch) ~= expected then return false; end
		entry = st.clone(entry);
		entry.attr.xmlns = nil;
		for _, child in ipairs(entry.tags) do child.attr.xmlns = nil; end
		size = size + #tostring(entry);
		if size > 131072 and expected > after then return false; end
		reply:add_child(entry);
		expected = expected + 1;
		return true;
	end
	local ok = true;
	for _, entry in commit_log:find(self.key, { with = ("%d"):format(after), limit = 1 }) do ok = add(entry); end
	for _, entry in commit_log:find(self.key, { after = first, limit = 200 }) or function () end do
		if not ok then break; end
		ok = add(entry);
	end
	if pending and expected == d.epoch then reply:add_child(pending); end
	return reply;
end

function conv:discard()
	local d = self.data;
	d.gid, d.offer, d.epoch, d.group_info, d.tree, d.proposals, d.kps, d.private, d.public = nil, nil, nil, nil, nil, nil, nil, nil, nil;
	self.handle = nil;
	commit_log:delete(self.key);
	self:save();
end

function conv:reset(actor)
	local gid = self.data.gid;
	self:discard();
	self.emit(function (with)
		return st.stanza("reset", { xmlns = xmlns_mls, with = with, ["group-id"] = gid });
	end, nil, "reset", actor);
end

function conv:expire()
	commit_log:delete(self.key, { ["end"] = now() - commit_retention });
end

-- For spaces: why an application message can't be accepted, or nil
function conv:refuse_message(stanza)
	local d = self.data;
	if not d.gid then return no_group(); end
	local msg, err = native.private_message(base64.decode(stanza:get_child_text("encrypted", xmlns_mls) or "") or "");
	if not msg then return mkerr("modify", "bad-request", nil, nil, err); end
	local current = msg.epoch == d.epoch or (msg.epoch == d.epoch - 1 and d.previous_ok and d.epoch_started >= now() - message_grace);
	if base64.encode(msg.group_id) ~= d.gid or not current then return stale(d); end
	if #d.proposals > 0 then return mkerr("wait", "conflict", "proposals-pending"); end
end

-- Answers a request to the Delivery Service. The caller has checked that the
-- sender belongs to the conversation and, for <reset/>, that they may do so.
function conv:handle_request(origin, stanza, with)
	local request = stanza.tags[1];
	local from = stanza.attr.from:match("^[^/]+");
	local name, iq_type = request.name, stanza.attr.type;
	local function fail(e) lib.send_error(origin, stanza, e); end
	local function answer(el, e)
		if not el then return fail(e); end
		origin.send(st.reply(stanza):add_child(el));
	end

	if iq_type == "get" and name == "parameters" then
		answer(self:parameters(with));
	elseif iq_type == "get" and name == "state" then
		answer(self:state(with));
	elseif iq_type == "get" and name == "commits" then
		answer(self:commits(request, with));
	elseif iq_type == "set" and name == "create" then
		self:create(from, request):next(function (proposals)
			answer(self:proposals_element(proposals, with));
		end):next(nil, fail);
	elseif iq_type == "set" and name == "commit" then
		local replied;
		self:commit(from, request, function (epoch, follow_up)
			replied = true;
			local committed = st.stanza("committed", { xmlns = xmlns_mls, with = with, epoch = ("%d"):format(epoch) });
			if follow_up then committed:add_child(follow_up); end
			answer(committed);
		end):next(nil, function (e)
			if replied then module:log("error", "After a commit in %s: %s", self.key, e); else fail(e); end
		end);
	elseif iq_type == "set" and name == "reset" then
		local group_id = request.attr["group-id"];
		if not group_id then return fail(mkerr("modify", "bad-request", nil, nil, "Missing 'group-id'")); end
		-- Otherwise a late request would discard the group that has replaced the damaged one
		if not self:is_current(group_id) then return fail(no_group()); end
		origin.send(st.reply(stanza));
		self:reset(from);
	else
		fail(mkerr("cancel", "feature-not-implemented"));
	end
	return true;
end

return lib;
