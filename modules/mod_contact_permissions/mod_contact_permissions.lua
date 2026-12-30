-- Server side of "Contact Permissions" (urn:xmpp:contact-permissions:0, 0.0.5): a list
-- of addresses with flags, which replaces the roster, and the online status.
--
-- Other modules ask with the event "contact-permission", see permission() below. They
-- get nil for an account that has no list yet, and then go by the roster as before.
-- Nothing here applies to mail.

local st = require "util.stanza";
local jid_split = require "util.jid".split;
local jid_bare = require "util.jid".bare;
local jid_prep = require "util.jid".prep;
local cache = require "util.cache";
local throttle = require "util.throttle";

local host = module.host;
local bare_sessions = prosody.bare_sessions;
local user_exists = require "core.usermanager".user_exists;

local xmlns = "urn:xmpp:contact-permissions:0";
local xmlns_disco = "http://jabber.org/protocol/disco#info";

local max_entries = module:get_option_number("contact_permissions_max", 5000);
local watch_time = 600;
local offline_delay = module:get_option_number("contact_permissions_offline_delay", 30);
local watches_per_hour = module:get_option_number("contact_permissions_watches_per_hour", 600);

-- What applies if neither the entry nor the user's defaults say anything: { saved, known }
local flags = {
	online = { true, true }, picture = { true, true }, bio = { true, true };
	delivered = { true, true }, calls = { true, true }, groups = { true, false };
};
local flag_order = { "online", "picture", "bio", "delivered", "calls", "groups" };

local lists = module:open_store("contact_permissions");

local function has_blocked(username, jid)
	local list = module:open_store("blocklist"):get(username);
	local _, domain = jid_split(jid);
	return list ~= nil and (list[jid] or list[domain]) and true or false;
end

local function load(username)
	local data, err = lists:get(username);
	if err then error(err); end
	return data;
end

-- What applies (section 5.3). 'flag' is one of the flags, "known", or "refused" for
-- whether the account is to be treated as if the user didn't exist.
local function permission(username, jid, flag)
	if jid == username.."@"..host then return flag ~= "refused"; end
	local data = load(username);
	if not data then return nil; end
	local entry = data.contacts[jid];
	if flag == "refused" then return not entry and data.closed == true; end
	if has_blocked(username, jid) or not entry then return false; end
	if flag == "known" then return true; end
	local value = entry.flags and entry.flags[flag];
	if value == nil then value = data[entry.saved and "saved" or "others"][flag]; end
	if value == nil then value = flags[flag][entry.saved and 1 or 2]; end
	return value;
end

module:hook("contact-permission", function (event)
	return permission(event.username, event.jid, event.flag);
end);

local function mkerr(origin, stanza, type, condition, text)
	origin.send(st.error_reply(stanza, type, condition, text));
	return true;
end

-- The list (section 6) --------------------------------------------------------------

local function contact_element(jid, entry)
	local attr = { jid = jid, saved = entry.saved and "true" or nil };
	for flag, value in pairs(entry.flags or {}) do attr[flag] = tostring(value); end
	return st.stanza("contact", attr);
end

local function list_element(data, known_version)
	local version = data and data.version or 0;
	local list = st.stanza("list", { xmlns = xmlns, version = ("%d"):format(version) });
	if not data or known_version == version then return list; end
	list:tag("defaults", { strangers = data.closed and "false" or nil });
	for _, kind in ipairs { "saved", "others" } do
		if next(data[kind]) then
			local attr = {};
			for flag, value in pairs(data[kind]) do attr[flag] = tostring(value); end
			list:tag(kind, attr):up();
		end
	end
	list:up();
	for jid, entry in pairs(data.contacts) do list:add_child(contact_element(jid, entry)); end
	return list;
end

local booleans = { ["true"] = true, ["1"] = true, ["false"] = false, ["0"] = false };

-- Reads the flags of an element, which may have no other attributes than 'allowed'.
-- Returns a table with true, false or "" for each flag that is there.
local function read_flags(el, allowed)
	if el.tags[1] or el:get_text() and el:get_text():find("%S") then return nil; end
	local result = {};
	for name, value in pairs(el.attr) do
		if name == "xmlns" then
			if value ~= xmlns then return nil; end
		elseif flags[name] then
			if value == "" then result[name] = "";
			elseif booleans[value] ~= nil then result[name] = booleans[value];
			else return nil; end
		elseif not allowed[name] then
			return nil;
		end
	end
	return result;
end

local function read_defaults(el)
	local strangers = el.attr.strangers;
	if strangers and booleans[strangers] == nil then return nil; end
	local result = { strangers = strangers and booleans[strangers], saved = {}, others = {} };
	for _, child in ipairs(el.tags) do
		local kind = child.name;
		if kind ~= "saved" and kind ~= "others" then return nil; end
		local values = read_flags(child, {});
		if not values then return nil; end
		for flag, value in pairs(values) do
			if value ~= "" then result[kind][flag] = value; end
		end
	end
	return result;
end

local function change(origin, stanza, username, el)
	local function bad() return mkerr(origin, stanza, "modify", "bad-request"); end
	local data = load(username) or { version = 0, contacts = {}, saved = {}, others = {} };
	local count, entries = 0, 0;
	for _ in pairs(data.contacts) do entries = entries + 1; end
	for _, child in ipairs(el.tags) do
		if child.name == "defaults" then
			local defaults = read_defaults(child);
			if not defaults then return bad(); end
			-- Stored as "closed": the SQL storage does not give back a top-level false
			data.closed, data.saved, data.others = defaults.strangers == false or nil, defaults.saved, defaults.others;
		elseif child.name == "contact" or child.name == "remove" then
			count = count + 1;
			local jid = jid_prep(child.attr.jid);
			if not jid or jid ~= jid_bare(jid) or count > 200 then return bad(); end
			local entry = data.contacts[jid];
			if child.name == "remove" then
				if entry then data.contacts[jid], entries = nil, entries - 1; end
			else
				local values = read_flags(child, { jid = true, saved = true });
				local saved = child.attr.saved;
				if not values or saved and booleans[saved] == nil then return bad(); end
				if not entry then
					entry, entries = { flags = {} }, entries + 1;
					data.contacts[jid] = entry;
				end
				entry.flags = entry.flags or {};
				if saved then entry.saved = booleans[saved] or nil; end
				for flag, value in pairs(values) do
					if value == "" then entry.flags[flag] = nil; else entry.flags[flag] = value; end
				end
			end
		else
			return bad();
		end
	end
	if entries > max_entries then return mkerr(origin, stanza, "wait", "resource-constraint"); end
	data.version = data.version + 1;
	local ok, err = lists:set(username, data);
	if not ok then
		module:log("error", "Could not store the contacts of %s: %s", username, err);
		return mkerr(origin, stanza, "wait", "internal-server-error");
	end
	local version = ("%d"):format(data.version);
	origin.send(st.reply(stanza):tag("change", { xmlns = xmlns, version = version }));
	local jid = username.."@"..host;
	for _, session in pairs(bare_sessions[jid] and bare_sessions[jid].sessions or {}) do
		if session ~= origin and session.full_jid then
			session.send(st.message({ type = "headline", from = jid, to = session.full_jid })
				:tag("changed", { xmlns = xmlns, version = version }));
		end
	end
	return true;
end

-- Online status (section 8) ---------------------------------------------------------

local online = {};   -- username to true while it is reported as online
local watchers = {}; -- username to { full JID of a client = expiry }
local watch_throttles = cache.new(10000);

local function using(username)
	local user = bare_sessions[username.."@"..host];
	for _, session in pairs(user and user.sessions or {}) do
		if session.using_app then return true; end
	end
	return false;
end

local function online_element(state)
	return st.stanza("online", { xmlns = xmlns, state = state and "true" or "false" });
end

local function announce(username, state)
	if (online[username] or false) == state then return; end
	online[username] = state or nil;
	local jid, now = username.."@"..host, os.time();
	for watcher, expires in pairs(watchers[username] or {}) do
		if expires <= now then
			watchers[username][watcher] = nil;
		elseif permission(username, jid_bare(watcher), "online") then
			module:send(st.message({ type = "headline", from = jid, to = watcher }):add_child(online_element(state)));
		end
	end
end

local function update(username)
	if using(username) then
		announce(username, true);
	elseif online[username] then
		-- A short interruption doesn't show
		module:add_timer(offline_delay, function ()
			if not using(username) then announce(username, false); end
		end);
	end
end

module:hook("resource-unbind", function (event)
	if not event.session.using_app then return; end
	event.session.using_app = nil;
	local username = event.session.username;
	module:add_timer(0, function () update(username); end);
end);

-- Requests --------------------------------------------------------------------------

module:hook("iq/bare", function (event)
	local origin, stanza = event.origin, event.stanza;
	local el = stanza.tags[1];
	local t = stanza.attr.type;
	if not el or el.attr.xmlns ~= xmlns or (t ~= "get" and t ~= "set") then return; end
	local own = origin.type == "c2s" and origin.host == host
		and (not stanza.attr.to or stanza.attr.to == origin.username.."@"..host);
	local username = own and origin.username or jid_split(stanza.attr.to);
	if t == "get" and el.name == "watch" then
		local from = jid_bare(stanza.attr.from);
		local limit = watch_throttles:get(from);
		if not limit then
			limit = throttle.create(watches_per_hour, 3600);
			watch_throttles:set(from, limit);
		end
		if not limit:poll(1) then return mkerr(origin, stanza, "wait", "resource-constraint"); end
		if not user_exists(username, host) or not permission(username, from, "online") then
			return mkerr(origin, stanza, "cancel", "service-unavailable");
		end
		watchers[username] = watchers[username] or {};
		watchers[username][stanza.attr.from] = os.time() + watch_time;
		origin.send(st.reply(stanza):add_child(online_element(online[username] or using(username))));
		if using(username) then online[username] = true; end
		return true;
	end
	if not own then return mkerr(origin, stanza, "auth", "forbidden"); end
	if t == "get" and el.name == "list" then
		origin.send(st.reply(stanza):add_child(list_element(load(username), tonumber(el.attr.version))));
		return true;
	elseif t == "set" and el.name == "change" then
		return change(origin, stanza, username, el);
	elseif t == "set" and el.name == "using" and booleans[el.attr.active] ~= nil then
		origin.using_app = booleans[el.attr.active] or nil;
		origin.send(st.reply(stanza));
		update(username);
		return true;
	end
	return mkerr(origin, stanza, "modify", "bad-request");
end, 1);

-- Strangers who are not wanted (section 6.3) ----------------------------------------

-- Whether 'from', somebody else's account, is to get the answer for an unknown account
local function refused(to, from)
	local username, to_host = jid_split(to);
	if to_host ~= host or not username then return false; end
	from = jid_bare(from);
	if not from or not from:find("@", 1, true) or from == username.."@"..host then return false; end
	return user_exists(username, host) and permission(username, from, "refused") == true;
end

-- Entries of spaces and letters of mail come from addresses that are not in the list
local function from_elsewhere(stanza)
	for _, child in ipairs(stanza.tags) do
		local ns = child.attr.xmlns;
		if ns and (ns == "urn:xmpp:groups:1" or ns:find("^urn:xmpp:mail%-")) then return true; end
	end
	return false;
end

local function message_hook(event)
	local origin, stanza = event.origin, event.stanza;
	local t = stanza.attr.type or "normal";
	if t ~= "chat" and t ~= "normal" or not stanza.attr.to or from_elsewhere(stanza)
	or not refused(stanza.attr.to, stanza.attr.from) then return; end
	return mkerr(origin, stanza, "cancel", "service-unavailable");
end

-- Before anything stores it
module:hook("message/bare", message_hook, 50);
module:hook("message/full", message_hook, 50);

-- Requests of a one-on-one chat that is hosted here, and calls. KeyPackage claims are
-- answered by mod_mls, like claims for an account without devices.
module:hook("iq/bare", function (event)
	local origin, stanza = event.origin, event.stanza;
	local el = stanza.tags[1];
	if not el or (stanza.attr.type ~= "get" and stanza.attr.type ~= "set") then return; end
	local ns = el.attr.xmlns;
	if not (ns == "urn:xmpp:calls:0" or ns == "urn:xmpp:mls:0" and el.attr.with and el.name ~= "claim") then return; end
	if stanza.attr.to and refused(stanza.attr.to, stanza.attr.from) then
		return mkerr(origin, stanza, "cancel", "service-unavailable");
	end
end, 150);

-- Discovery -------------------------------------------------------------------------

module:hook("account-disco-info", function (event)
	(event.reply or event.stanza):tag("feature", { var = xmlns }):up();
end);

-- Prosody tells the features of an account only to those with a presence subscription.
-- Without a roster there is none, so everybody who is not blocked gets them.
module:hook("iq-get/bare/"..xmlns_disco..":query", function (event)
	local origin, stanza = event.origin, event.stanza;
	local username = stanza.attr.to and jid_split(stanza.attr.to);
	if not username or not user_exists(username, host) or stanza.tags[1].attr.node then return; end
	local from = jid_bare(stanza.attr.from);
	if from == stanza.attr.to or has_blocked(username, from) or permission(username, from, "refused") == true then return; end
	local reply = st.reply(stanza):tag("query", { xmlns = xmlns_disco });
	reply:tag("identity", { category = "account", type = "registered" }):up();
	module:fire_event("account-disco-info", { origin = origin, stanza = stanza, reply = reply });
	origin.send(reply);
	return true;
end, 1);

module:hook_global("user-deleted", function (event)
	if event.host == host then lists:set(event.username, nil); end
end);
