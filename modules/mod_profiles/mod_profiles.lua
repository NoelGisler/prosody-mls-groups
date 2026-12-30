-- Server side of "Encrypted Profiles" (urn:xmpp:profile:0, 0.0.5): stores the
-- encrypted picture and bio of each account, and hands them to those who have the
-- flag for them in the list of mod_contact_permissions.

local st = require "util.stanza";
local base64 = require "util.encodings".base64;
local jid_split = require "util.jid".split;
local jid_bare = require "util.jid".bare;

module:depends("contact_permissions");

local host = module.host;
local user_exists = require "core.usermanager".user_exists;

local xmlns = "urn:xmpp:profile:0";
-- Always the same size: nonce, content padded to a fixed length, tag
local sizes = { picture = 32796, bio = 2076 };
local names = { "picture", "bio" };

local profiles = module:open_store("profiles");

module:hook("account-disco-info", function (event)
	(event.reply or event.stanza):tag("feature", { var = xmlns }):up();
end);

local function mkerr(origin, stanza, type, condition)
	origin.send(st.error_reply(stanza, type, condition));
	return true;
end

local function store(origin, stanza, username, el)
	local parts, seen = {}, {};
	for _, part in ipairs(el.tags) do
		local name, key = part.attr.name, part.attr.key or "";
		local data = (part:get_text() or ""):gsub("%s", "");
		local raw = base64.decode(data);
		if part.name ~= "part" or not sizes[name] or seen[name] or #key ~= 16 or key:find("[^0-9a-f]")
		or not raw or #raw ~= sizes[name] or base64.encode(raw) ~= data then
			return mkerr(origin, stanza, "modify", "bad-request");
		end
		seen[name] = true;
		parts[#parts+1] = { name = name, key = key, data = data };
	end
	if not parts[1] then return mkerr(origin, stanza, "modify", "bad-request"); end
	local profile, err = profiles:get(username);
	if err then error(err); end
	profile = profile or {};
	local reply = st.reply(stanza):tag("store", { xmlns = xmlns });
	for _, part in ipairs(parts) do
		local version = (profile[part.name] and profile[part.name].version or 0) + 1;
		profile[part.name] = { key = part.key, data = part.data, version = version };
		reply:tag("part", { name = part.name, key = part.key, version = ("%d"):format(version) }):up();
	end
	if not profiles:set(username, profile) then return mkerr(origin, stanza, "wait", "internal-server-error"); end
	origin.send(reply); -- nobody else is told
	return true;
end

local function fetch(origin, stanza, username, el)
	local from = jid_bare(stanza.attr.from);
	local allowed = {};
	if user_exists(username, host) then
		for _, name in ipairs(names) do
			allowed[name] = module:fire_event("contact-permission", { username = username, jid = from, flag = name }) == true;
		end
	end
	-- The same answer as for an account that doesn't exist
	if not allowed.picture and not allowed.bio then return mkerr(origin, stanza, "cancel", "service-unavailable"); end
	local profile = profiles:get(username) or {};
	local reply = st.reply(stanza):tag("fetched", { xmlns = xmlns });
	for _, name in ipairs(names) do
		local part = allowed[name] and profile[name];
		if part then
			reply:tag("part", { name = name, key = part.key, version = ("%d"):format(part.version) });
			if tonumber(el.attr[name]) ~= part.version then reply:text(part.data); end
			reply:up();
		end
	end
	origin.send(reply);
	return true;
end

module:hook("iq/bare", function (event)
	local origin, stanza = event.origin, event.stanza;
	local el = stanza.tags[1];
	local t = stanza.attr.type;
	if not el or el.attr.xmlns ~= xmlns or (t ~= "get" and t ~= "set") then return; end
	local own = origin.type == "c2s" and origin.host == host
		and (not stanza.attr.to or stanza.attr.to == origin.username.."@"..host);
	local username = own and origin.username or jid_split(stanza.attr.to);
	if t == "get" and el.name == "fetch" then
		return fetch(origin, stanza, username, el);
	elseif t == "set" and el.name == "store" then
		if not own then return mkerr(origin, stanza, "auth", "forbidden"); end
		return store(origin, stanza, username, el);
	end
	return mkerr(origin, stanza, "modify", "bad-request");
end, 1);

module:hook_global("user-deleted", function (event)
	if event.host == host then profiles:set(event.username, nil); end
end);
