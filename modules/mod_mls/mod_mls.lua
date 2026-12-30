-- MLS End-to-End Encryption (urn:xmpp:mls:0), account server
--
-- Device registry, KeyPackages, device linking, and the Delivery
-- Service for one-on-one chats. Load it on a VirtualHost.

local st = require "util.stanza";
local jid_bare = require "util.jid".bare;
local jid_split = require "util.jid".split;
local jid_resource = require "util.jid".resource;
local base64 = require "util.encodings".base64;
local cache = require "util.cache";
local throttle = require "util.throttle";
local rostermanager = require "core.rostermanager";
local user_exists = require "core.usermanager".user_exists;
local new_id = require "util.id".medium;
local now = os.time;

local host = module.host;
local bare_sessions = prosody.bare_sessions;

local ds = module:require "mod_mls/mls_ds";
local native, mkerr, send_error = ds.native, ds.error, ds.send_error;
local xmlns_mls = ds.xmlns;
-- luacheck: globals hosted_chat is_removed

module:depends("mam");
ds.serve_blobs("/mls");

local dormant_after = module:get_option_number("mls_dormant_days", 60) * 86400;
local pending_lifetime = 86400;
local link_timeout = 600;
local low_supply = 20;
local max_devices = module:get_option_number("mls_max_devices", 20);
local max_key_packages = module:get_option_number("mls_max_key_packages", 200);
local allow_strangers = module:get_option_boolean("mls_allow_strangers", true);
local claims_per_hour = module:get_option_number("mls_claims_per_hour", 30);
-- A space claims once for each private channel, all from the same address
local space_claims_per_hour = module:get_option_number("mls_space_claims_per_hour", 300);

local accounts = module:open_store("mls_account");
local packages = module:open_store("mls_key_packages");
local chats = module:open_store("mls_chats");
local chat_index = module:open_store("mls_chat_index");
local outbox = module:open_store("mls_announcements"); -- by user: { [ds] = true }

module:add_feature(xmlns_mls);
module:hook("account-disco-info", function (event)
	(event.reply or event.stanza):tag("feature", { var = xmlns_mls }):up();
end);

-- Accounts ---------------------------------------------------------------------

local function load_account(username)
	local account = accounts:get(username) or {};
	account.devices = account.devices or {};
	account.removed = account.removed or {};
	account.services = account.services or {};
	-- Neither is kept any more: a backup of the identity key and the names of devices
	account.recovery = nil;
	for _, device in pairs(account.devices) do device.name = nil; end
	-- pending devices are dropped after a day
	for id, device in pairs(account.devices) do
		if device.status == "pending" and device.added < now() - pending_lifetime then account.devices[id] = nil; end
	end
	return account;
end

local function save_account(username, account)
	local ok, err = accounts:set(username, account);
	if not ok then
		module:log("error", "Could not store the devices of %s: %s", username, err);
		error(mkerr("wait", "internal-server-error"));
	end
end

local function sorted_devices(account)
	local list = {};
	for id, device in pairs(account.devices) do list[#list+1] = { id = id, device = device }; end
	table.sort(list, function (a, b)
		if a.device.added ~= b.device.added then return a.device.added < b.device.added; end
		return a.id < b.id;
	end);
	return list;
end

local function device_list(account, own)
	local el = st.stanza("devices", { xmlns = xmlns_mls, ["identity-key"] = account.identity });
	for _, item in ipairs(sorted_devices(account)) do
		local d = item.device;
		if own then
			el:tag("device", { id = item.id, status = d.status });
			if d.certificate then el:text_tag("certificate", d.certificate); end
			if d.status == "pending" then
				el:text_tag("signature-key", d.signature_key, { scheme = d.scheme });
				if d.commitment then el:text_tag("commitment", d.commitment); end
			end
			if d.link_proof then el:text_tag("link-proof", d.link_proof); end
			el:up();
		elseif d.status == "active" then
			el:tag("device", { id = item.id, status = "active" }):text_tag("certificate", d.certificate):up();
		end
	end
	if not own and #el.tags == 0 then return st.stanza("devices", { xmlns = xmlns_mls }); end
	return el;
end

-- Sends a headline to the user's sessions that take part
local function notify(username, child, filter)
	local bare = username.."@"..host;
	local user = bare_sessions[bare];
	local sent = 0;
	for _, session in pairs(user and user.sessions or {}) do
		if session.mls_interested and (not filter or filter(session)) then
			session.send(st.message({ type = "headline", from = bare, to = session.full_jid, id = new_id() }):add_child(st.clone(child)));
			sent = sent + 1;
		end
	end
	return sent;
end

-- Announcing changes to the Delivery Services (section 8.3) ----------------------

local announcing = {};

local function announce_to(username, service)
	local key = username.." "..service;
	if announcing[key] then announcing[key] = "again"; return; end
	announcing[key] = true;
	local iq = st.iq({ type = "set", from = username.."@"..host, to = service, id = new_id() })
		:tag("devices-changed", { xmlns = xmlns_mls });
	ds.send_iq(iq, 60):next(function () return true; end, function (e)
		-- The service answered, and does not know us any more
		local condition = type(e) == "table" and e.condition;
		return condition == "item-not-found" or condition == "forbidden" or condition == "gone";
	end):next(function (done)
		local again = announcing[key] == "again";
		announcing[key] = nil;
		if again then return announce_to(username, service); end
		if done then
			local queue = outbox:get(username) or {};
			queue[service] = nil;
			outbox:set(username, next(queue) and queue or nil);
		end
	end):next(nil, function (e)
		announcing[key] = nil;
		module:log("error", "Announcing devices of %s to %s: %s", username, service, e);
	end);
end

local function announce(username, account)
	if not next(account.services) then return; end
	local queue = outbox:get(username) or {};
	for service in pairs(account.services) do queue[service] = true; end
	outbox:set(username, queue);
	for service in pairs(account.services) do announce_to(username, service); end
end

local function retry_announcements()
	local list = {};
	for username in outbox:users() do list[#list+1] = username; end
	for _, username in ipairs(list) do
		for service in pairs(outbox:get(username) or {}) do announce_to(username, service); end
	end
end
module:hourly("Repeat announcements of changed MLS devices", retry_announcements);
module:add_timer(60, retry_announcements);

local function devices_changed(username, account)
	notify(username, device_list(account, true));
	announce(username, account);
	module:fire_event("mls-devices-changed", { username = username }); -- for mod_calls
end

-- Requests from the user's own clients --------------------------------------------

local function check_device_id(id)
	return id and #id == 32 and id:match("^[0-9a-f]+$");
end

local function decode_exact(b64, len)
	local data = b64 and base64.decode((b64:gsub("%s+", "")));
	return data and #data == len and base64.encode(data) or nil;
end

local function bad(text, app) return mkerr("cancel", "bad-request", app, nil, text); end

-- Checks a certificate from a request against account, device and identity key
local function check_certificate(el, username, device_id, identity)
	local text = el:get_child_text("certificate");
	local cert, err = native.certificate(base64.decode((text or ""):gsub("%s+", "") .. "") or "");
	if not cert then return nil, bad(err, "invalid-certificate"); end
	if cert.account ~= username.."@"..host or cert.device ~= device_id
	or base64.encode(cert.identity_key) ~= identity then
		return nil, bad("Certificate is for another account, device or identity", "invalid-certificate");
	end
	return cert, (text:gsub("%s+", ""));
end

local function bind_session(session, id, device)
	session.mls_interested = true;
	session.mls_device = id;
	if device then device.seen, device.resource = now(), session.resource; end
end

local function new_active_device(session, el, cert, cert_text)
	local device = {
		status = "active", added = now(), certificate = cert_text;
		signature_key = base64.encode(cert.signature_key), scheme = cert.scheme;
	};
	bind_session(session, el.attr.device, device);
	return device;
end

local function registered(status) return st.stanza("registered", { xmlns = xmlns_mls, status = status }); end

local own = {}; -- [type:name] = function (session, username, account, element) -> reply element or true, or nil and error

own["get:devices"] = function (session, username, account, el)
	local id = el.attr.device;
	if id and not check_device_id(id) then return nil, bad("Invalid device ID"); end
	session.mls_interested = true;
	local device = id and account.devices[id];
	if device then
		-- A dormant device sees that it is one, and stays so until it publishes KeyPackages
		bind_session(session, id, device);
		save_account(username, account);
	elseif id then
		session.mls_device = nil; -- removed; the client sees that it is not in the list
	end
	return device_list(account, true);
end

own["set:register"] = function (session, username, account, el)
	local id = el.attr.device;
	if not check_device_id(id) then return nil, bad("Invalid device ID"); end
	if account.removed[id] then return nil, mkerr("auth", "forbidden", "inactive-device"); end
	local existing = account.devices[id];
	if existing and existing.status == "dormant" then return nil, mkerr("auth", "forbidden", "inactive-device"); end
	local n = 0;
	for _ in pairs(account.devices) do n = n + 1; end
	if not existing and n >= max_devices then return nil, mkerr("wait", "resource-constraint", nil, nil, "Too many devices"); end

	if el:get_child("certificate") then
		local identity = decode_exact(el.attr["identity-key"], 32) or account.identity;
		if not identity then return nil, bad("identity-key is missing"); end
		if account.identity and account.identity ~= identity then return nil, mkerr("cancel", "conflict"); end
		local cert, cert_text = check_certificate(el, username, id, identity);
		if not cert then return nil, cert_text; end
		if existing and existing.signature_key ~= base64.encode(cert.signature_key) then
			return nil, mkerr("cancel", "conflict", nil, nil, "Device ID is in use");
		end
		account.identity = identity;
		account.devices[id] = new_active_device(session, el, cert, cert_text);
		save_account(username, account);
		devices_changed(username, account);
		return registered("active");
	end

	-- Without a certificate: has to be approved by another device
	if not account.identity then return nil, bad("The first device needs a certificate"); end
	local key_el = el:get_child("signature-key");
	local key = key_el and key_el:get_text():gsub("%s+", "");
	local scheme = key_el and key_el.attr.scheme;
	if not key or not base64.decode(key) or #key == 0 or not scheme or not scheme:match("^0x%x%x%x%x$") then
		return nil, bad("signature-key is missing or invalid");
	end
	local commitment = el:get_child("commitment");
	local proof = el:get_child("link-proof");
	commitment = commitment and decode_exact(commitment:get_text(), 32);
	proof = proof and decode_exact(proof:get_text(), 32);
	if existing and (existing.status ~= "pending" or existing.signature_key ~= key) then
		return nil, mkerr("cancel", "conflict", nil, nil, "Device ID is in use");
	elseif existing and existing.confirmed and commitment ~= existing.commitment then
		return nil, mkerr("cancel", "conflict", nil, nil, "The commitment can't be changed any more");
	end
	account.devices[id] = {
		status = "pending", added = existing and existing.added or now();
		signature_key = key, scheme = scheme:lower(), commitment = commitment, link_proof = proof;
		confirmed = existing and existing.confirmed, confirmed_by = existing and existing.confirmed_by;
	};
	bind_session(session, id, account.devices[id]);
	save_account(username, account);
	notify(username, device_list(account, true), function (s) return s ~= session; end);
	return registered("pending");
end

own["set:confirm"] = function (session, username, account, el)
	local id = el.attr.device;
	local device = account.devices[id];
	if not device or device.status ~= "pending" or not device.commitment then return nil, mkerr("cancel", "item-not-found"); end
	if device.confirmed then return nil, mkerr("cancel", "conflict"); end
	local nonce, identity = decode_exact(el.attr.nonce, 32), decode_exact(el.attr["identity-key"], 32);
	if not nonce or not identity then return nil, bad("Invalid nonce or identity key"); end
	local forward = st.stanza("confirm", { xmlns = xmlns_mls, device = id, ["identity-key"] = identity, nonce = nonce });
	-- The nonce counts only if the new device is there to receive it
	if notify(username, forward, function (s) return s.mls_device == id; end) == 0 then
		return nil, mkerr("wait", "recipient-unavailable");
	end
	device.confirmed, device.confirmed_by = now(), session.full_jid;
	save_account(username, account);
	return true;
end

own["set:reveal"] = function (session, username, account, el)
	local id = el.attr.device;
	local device = account.devices[id];
	if not device or device.status ~= "pending" or not device.confirmed or session.mls_device ~= id then
		return nil, mkerr("cancel", "item-not-found");
	elseif device.confirmed < now() - link_timeout then
		return nil, mkerr("cancel", "gone", nil, nil, "The exchange took too long");
	end
	local nonce = decode_exact(el.attr.nonce, 32);
	if not nonce then return nil, bad("Invalid nonce"); end
	local forward = st.stanza("reveal", { xmlns = xmlns_mls, device = id, nonce = nonce });
	if notify(username, forward, function (s) return s.full_jid == device.confirmed_by; end) == 0 then
		return nil, mkerr("wait", "recipient-unavailable");
	end
	return true;
end

own["set:approve"] = function (_, username, account, el)
	local id = el.attr.device;
	local device = account.devices[id];
	if not device or device.status ~= "pending" then return nil, mkerr("cancel", "item-not-found"); end
	local cert, cert_text = check_certificate(el, username, id, account.identity);
	if not cert then return nil, cert_text; end
	if base64.encode(cert.signature_key) ~= device.signature_key or cert.scheme ~= device.scheme then
		return nil, bad("Certificate is for another signature key", "invalid-certificate");
	end
	device.status, device.certificate, device.seen = "active", cert_text, now();
	device.commitment, device.confirmed, device.confirmed_by = nil, nil, nil;
	local proof = el:get_child("link-proof");
	device.link_proof = proof and decode_exact(proof:get_text(), 32);
	save_account(username, account);
	devices_changed(username, account);
	return true;
end

local function package_key(username, id) return username.."/"..id; end

own["set:remove-device"] = function (_, username, account, el)
	local id = el.attr.device;
	local device = account.devices[id];
	if not device then return nil, mkerr("cancel", "item-not-found"); end
	account.devices[id] = nil;
	account.removed[id] = now();
	packages:set(package_key(username, id), nil);
	save_account(username, account);
	module:log("info", "MLS device %s of %s was removed", id, username);
	module:fire_event("mls-device-removed", { username = username, host = host, device = id, resource = device.resource });
	if device.status == "pending" then
		notify(username, device_list(account, true));
	else
		devices_changed(username, account);
	end
	return true;
end

own["set:reset-identity"] = function (session, username, account, el)
	local id, identity = el.attr.device, decode_exact(el.attr["identity-key"], 32);
	if not check_device_id(id) or not identity then return nil, bad("Invalid device ID or identity key"); end
	if account.removed[id] or account.devices[id] then return nil, mkerr("cancel", "conflict", nil, nil, "Use a new device ID"); end
	if identity == account.identity then return nil, mkerr("cancel", "conflict", nil, nil, "This is the current identity key"); end
	local cert, cert_text = check_certificate(el, username, id, identity);
	if not cert then return nil, cert_text; end
	for old in pairs(account.devices) do
		account.removed[old] = now();
		packages:set(package_key(username, old), nil);
	end
	account.identity, account.reset_at = identity, now();
	account.devices = { [id] = new_active_device(session, el, cert, cert_text) };
	save_account(username, account);
	module:log("warn", "The MLS identity of %s was reset from %s", username, session.full_jid);
	devices_changed(username, account);
	return registered("active");
end

-- KeyPackages: { list = { { data, suite, expires } }, last = { [suite] = { data, expires } } }

local function load_packages(username, id)
	local store = packages:get(package_key(username, id)) or {};
	store.list, store.last = store.list or {}, store.last or {};
	local valid = {};
	for _, p in ipairs(store.list) do
		if p.expires > now() then valid[#valid+1] = p; end
	end
	store.list = valid;
	for suite, p in pairs(store.last) do
		if p.expires <= now() then store.last[suite] = nil; end
	end
	return store;
end

local function supply(id, store)
	return st.stanza("supply", { xmlns = xmlns_mls, device = id, available = ("%d"):format(#store.list) });
end

own["set:publish"] = function (_, username, account, el)
	local id = el.attr.device;
	local device = account.devices[id];
	if not device or device.status == "pending" then return nil, mkerr("auth", "forbidden", "inactive-device"); end
	local store = load_packages(username, id);
	local was_empty = #store.list == 0 and not next(store.last);
	local replace = el.attr.replace;
	if replace == "true" or replace == "1" then store = { list = {}, last = {} }; end
	local count = 0;
	for kp_el in el:childtags("key-package") do
		count = count + 1;
		if kp_el.attr.url then return nil, mkerr("cancel", "feature-not-implemented", nil, nil, "KeyPackages have to be sent inline"); end
		if count > max_key_packages then return nil, mkerr("modify", "not-acceptable", nil, nil, "Too many KeyPackages"); end
		local text = (kp_el:get_text() or ""):gsub("%s+", "");
		local kp, err = native.key_package(base64.decode(text) or "");
		if not kp then return nil, bad(err, "invalid-certificate"); end
		if kp.account ~= username.."@"..host or kp.device ~= id or base64.encode(kp.identity_key) ~= account.identity
		or base64.encode(kp.signature_key) ~= device.signature_key then
			return nil, bad("KeyPackage is for another device", "invalid-certificate");
		end
		local p = { data = text, suite = kp.suite, expires = kp.not_after };
		local last = kp_el.attr["last-resort"];
		if last == "true" or last == "1" then store.last[kp.suite] = p; else table.insert(store.list, p); end
	end
	if count == 0 then return nil, bad("No KeyPackages"); end
	while #store.list > max_key_packages do table.remove(store.list, 1); end
	if not packages:set(package_key(username, id), store) then return nil, mkerr("wait", "internal-server-error"); end

	if device.status == "dormant" then
		-- It is back, with keys that nobody has seen yet
		device.status, device.seen = "active", now();
		save_account(username, account);
		devices_changed(username, account);
	elseif was_empty then
		announce(username, account); -- from now on, it can be added without its help
	end
	return supply(id, store);
end

-- For mail: when the account has last started over with a new identity key
module:hook("mls-identity-reset", function (event)
	return load_account(event.username).reset_at;
end);

-- For mail: a removed or dormant device no longer gets at the mailbox
module:hook("mls-device-status", function (event)
	local device = load_account(event.username).devices[event.device];
	return device and device.status or nil;
end);

-- For mail: since when this device of the account is active
module:hook("mls-active-device", function (event)
	local device = load_account(event.username).devices[event.device];
	return device and device.status == "active" and device.added or nil;
end);

-- Removes what earlier versions have stored
module:add_timer(1, function ()
	local users = {};
	for username in accounts:users() do users[#users+1] = username; end
	for _, username in ipairs(users) do
		local stored = accounts:get(username);
		local old = stored and stored.recovery ~= nil;
		for _, device in pairs(stored and stored.devices or {}) do old = old or device.name ~= nil; end
		if old then save_account(username, load_account(username)); end
	end
end);

-- Requests from others --------------------------------------------------------------

local wanted = cache.new(1000); -- "user peer" that one of our clients talks to
local claim_throttles = cache.new(10000);

local function peer_in_roster(username, jid)
	local known = module:fire_event("contact-permission", { username = username, jid = jid, flag = "known" });
	if known ~= nil then return known; end
	local roster = rostermanager.load_roster(username, host);
	local item = roster and roster[jid];
	return item and item.subscription ~= "none";
end

-- 'with' is the other account of a one-on-one chat, or nil for spaces
local function may_claim(username, from, with)
	if not with then
		return module:fire_event("mls-authorize-claim", { username = username, from = from }) == true;
	end
	if from == username.."@"..host then return true; end
	if with ~= from then return false; end
	if wanted:get(username.." "..from) or peer_in_roster(username, from) then return true; end
	return allow_strangers and not module:fire_event("contact-permission", { username = username, jid = from, flag = "refused" });
end

-- Hands out KeyPackages. 'service' is told about changed devices from now on.
local function claim_packages(username, service, claim)
	local reply = st.stanza("claimed", { xmlns = xmlns_mls });
	local account = load_account(username);
	if not account.services[service] then
		account.services[service] = true;
		save_account(username, account);
	end
	local only;
	for device in claim:childtags("device") do
		only = only or {};
		only[device.attr.id or ""] = true;
	end
	local suite = (claim.attr.suite or ""):lower();
	for _, item in ipairs(sorted_devices(account)) do
		if item.device.status == "active" and (not only or only[item.id]) then
			reply.attr["identity-key"] = account.identity;
			reply:tag("device", { id = item.id, status = "active" });
			local store = load_packages(username, item.id);
			local package;
			for i, p in ipairs(store.list) do
				if p.suite == suite then package = table.remove(store.list, i); break; end
			end
			if package then
				-- Has to be gone before it is handed out
				if not packages:set(package_key(username, item.id), store) then error("Could not store KeyPackages"); end
			else
				package = store.last[suite];
			end
			if package then reply:text_tag("key-package", package.data); end
			if #store.list < low_supply then
				notify(username, supply(item.id, store), function (s) return s.mls_device == item.id; end);
			end
			reply:up();
		end
	end
	return reply;
end

-- mod_mail_accounts decides by itself who may add its users to a topic
module:hook("mls-claim-packages", function (event)
	return claim_packages(event.username, event.service, event.claim);
end);

local function handle_claim(username, stanza)
	local from = stanza.attr.from;
	local claim = stanza.tags[1];
	local allowed = may_claim(username, from, claim.attr.with);
	-- Only a space from the user's list gets the higher limit
	local by_space = allowed and not claim.attr.with;
	local key = username.." "..from..(by_space and " space" or "");
	local limit = claim_throttles:get(key);
	if not limit then
		limit = throttle.create(by_space and space_claims_per_hour or claims_per_hour, 3600);
		claim_throttles:set(key, limit);
	end
	if not limit:poll(1) or not allowed then
		module:log("info", "Refused claim for %s by %s", username, from);
		return st.stanza("claimed", { xmlns = xmlns_mls });
	end
	return claim_packages(username, from, claim);
end

-- Delivery Service for one-on-one chats -----------------------------------------------

local loaded_chats = cache.new(500);

-- The chat between a local account and another one, hosted by the local account
local function get_chat(username, other)
	local jid = username.."@"..host;
	local key = username.."/"..other;
	local chat = loaded_chats:get(key);
	if chat then return chat; end
	local members = jid == other and { jid } or { jid, other };
	table.sort(members);
	chat = ds.new {
		key = key, jid = jid, kind = "direct";
		data = chats:get(key);
		peer = function (account) return account == jid and other or jid; end;
		accounts = function () return members; end;
		addresses = function () return members; end;
		save_state = function (data)
			local index = chat_index:get(username) or {};
			if not index[other] then
				index[other] = true;
				chat_index:set(username, index);
			end
			local ok, err = chats:set(key, data);
			module:fire_event("mls-chat-changed", { username = username, other = other }); -- for mod_calls
			return ok, err;
		end;
		emit = function (build, recipients)
			for _, account in ipairs(recipients or members) do
				local with = account == jid and other or jid;
				local message = st.message({ type = "normal", id = new_id(), from = jid, to = account });
				for _, child in ipairs { build(with) } do message:add_child(child); end
				module:send(message:tag("store", { xmlns = "urn:xmpp:hints" }));
			end
		end;
	};
	loaded_chats:set(key, chat);
	return chat;
end

-- The account with the smaller hash hosts the chat
local function hosts_chat(jid, other)
	return jid == other or native.sha256(jid) < native.sha256(other);
end

-- For mod_calls: the chat, if its Delivery Service is that of our user
function hosted_chat(username, other)
	return hosts_chat(username.."@"..host, other) and get_chat(username, other) or nil;
end

function is_removed(username, device) return load_account(username).removed[device] ~= nil; end

local ds_requests = {
	["get:parameters"] = true, ["set:create"] = true, ["set:commit"] = true;
	["get:state"] = true, ["get:commits"] = true, ["set:reset"] = true;
};

local function handle_chat_request(origin, stanza, username)
	local from, jid = jid_bare(stanza.attr.from), username.."@"..host;
	local with = stanza.tags[1].attr.with;
	-- 'with' is the other account from the point of view of the client
	local other;
	if from == jid then
		other = with and jid_bare(with);
		if other ~= with then other = nil; end
	elseif with == jid then
		other = from;
	end
	if not other or not other:find("@", 1, true) then
		return send_error(origin, stanza, mkerr("modify", "bad-request", nil, nil, "Missing or wrong 'with'"));
	elseif not hosts_chat(jid, other) then
		return send_error(origin, stanza, mkerr("cancel", "item-not-found", nil, nil, "The other account hosts this chat"));
	end
	return get_chat(username, other):handle_request(origin, stanza, with);
end

local function handle_devices_changed(username, from)
	local jid = username.."@"..host;
	if from == jid then
		for other in pairs(chat_index:get(username) or {}) do get_chat(username, other):devices_changed(jid); end
		return true;
	end
	if not (chat_index:get(username) or {})[from] then return false; end
	get_chat(username, from):devices_changed(from);
	return true;
end

-- Cache and delivery receipts ------------------------------------------------------------

local message_cache = module:require "mod_mls/mls_cache";
message_cache.setup(function (username)
	local active, account = {}, load_account(username);
	for id, device in pairs(account.devices) do
		if device.status == "active" then active[id] = true; end
	end
	return active, next(account.devices) ~= nil or next(account.removed) ~= nil;
end);

-- Dispatcher --------------------------------------------------------------------------

local server_requests = { ["set:claim"] = true, ["set:devices-changed"] = true, ["set:release"] = true };

local function handle_iq(event)
	local origin, stanza = event.origin, event.stanza;
	local el = stanza.tags[1];
	if not el or el.attr.xmlns ~= xmlns_mls or (stanza.attr.type ~= "get" and stanza.attr.type ~= "set") then return; end
	local request = stanza.attr.type..":"..el.name;
	local username = stanza.attr.to and jid_split(stanza.attr.to) or origin.username;
	local from = stanza.attr.from;
	if not user_exists(username, host) then
		-- Looks like an account without devices
		if request == "get:devices" then
			origin.send(st.reply(stanza):add_child(device_list({ devices = {} })));
			return true;
		end
		return send_error(origin, stanza, mkerr("cancel", "service-unavailable"));
	end

	if server_requests[request] then
		if jid_resource(from) then return send_error(origin, stanza, mkerr("auth", "forbidden")); end
		if request == "set:claim" then
			origin.send(st.reply(stanza):add_child(handle_claim(username, stanza)));
		elseif request == "set:release" then
			local account = load_account(username);
			account.services[from] = nil;
			save_account(username, account);
			origin.send(st.reply(stanza));
		elseif handle_devices_changed(username, from) then
			origin.send(st.reply(stanza));
		else
			send_error(origin, stanza, mkerr("cancel", "item-not-found"));
		end
		return true;
	end

	if ds_requests[request] then return handle_chat_request(origin, stanza, username); end

	local is_own = origin.type == "c2s" and origin.username == username and origin.host == host;
	if request == "get:devices" and not is_own then
		origin.send(st.reply(stanza):add_child(device_list(load_account(username))));
		return true;
	end
	local handler = own[request];
	if not handler then return send_error(origin, stanza, mkerr("cancel", "feature-not-implemented")); end
	if not is_own then return send_error(origin, stanza, mkerr("auth", "forbidden")); end

	local reply, err = handler(origin, username, load_account(username), el);
	if not reply then return send_error(origin, stanza, err); end
	local result = st.reply(stanza);
	if reply ~= true then result:add_child(reply); end
	origin.send(result);
	return true;
end
module:hook("iq/bare", ds.guard(handle_iq), 1);

-- Chats that our own clients set up with another server's Delivery Service
module:hook("pre-iq/bare", function (event)
	local origin, stanza = event.origin, event.stanza;
	local el = stanza.tags[1];
	if origin.type == "c2s" and el and el.attr.xmlns == xmlns_mls and (el.name == "create" or el.name == "parameters") then
		wanted:set(origin.username.." "..jid_bare(stanza.attr.to or origin.full_jid), true);
	end
end);

-- Notifications from a Delivery Service go to all devices, after mod_mam has
-- stored them and before anything picks a single resource
local notifications = { proposals = true, commit = true, welcome = true, reset = true };
module:hook("message/bare", function (event)
	local stanza = event.stanza;
	local el;
	for _, child in ipairs(stanza.tags) do
		if child.attr.xmlns == xmlns_mls and notifications[child.name] then el = child; break; end
	end
	local t = stanza.attr.type or "normal";
	if not el or t ~= "normal" or not stanza.attr.from or jid_resource(stanza.attr.from) then return; end
	local bare = jid_bare(stanza.attr.to or stanza.attr.from);
	local user = bare_sessions[bare];
	for _, session in pairs(user and user.sessions or {}) do
		if session.mls_interested then session.send(stanza); end
	end
	return true;
end, -0.3);

-- Maintenance -----------------------------------------------------------------------------

module:daily("Mark unused MLS devices as dormant", function ()
	local list = {};
	for username in accounts:users() do list[#list+1] = username; end
	for _, username in ipairs(list) do
		local account = load_account(username);
		local changed;
		for id, device in pairs(account.devices) do
			local user = bare_sessions[username.."@"..host];
			for _, session in pairs(user and user.sessions or {}) do
				if session.mls_device == id then device.seen = now(); end
			end
			if device.status == "active" and (device.seen or device.added) < now() - dormant_after then
				device.status, changed = "dormant", true;
				packages:set(package_key(username, id), nil);
			end
		end
		save_account(username, account);
		if changed then devices_changed(username, account); end
		for other in pairs(chat_index:get(username) or {}) do get_chat(username, other):expire(); end
	end
end);

module:hook_global("user-deleted", function (event)
	if event.host ~= host then return; end
	local username = event.username;
	for id in pairs(load_account(username).devices) do packages:set(package_key(username, id), nil); end
	for other in pairs(chat_index:get(username) or {}) do
		get_chat(username, other):discard();
		chats:set(username.."/"..other, nil);
		loaded_chats:set(username.."/"..other, nil);
	end
	for _, store in ipairs { accounts, chat_index, outbox } do store:set(username, nil); end
	message_cache.remove_user(username);
end);
