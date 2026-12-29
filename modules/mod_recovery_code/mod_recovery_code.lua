-- Account Recovery Code (urn:xmpp:recovery-code:0)
--
-- Keeps the list that says which key backups an account has and which recovery code each was
-- made with. It never sees a code, only IDs from which the code can't be computed.
-- Load it on a VirtualHost.
--
-- Modules that store a backup answer the event "recovery-backups" by setting backups[namespace]
-- to the stored text, or to false if there is none, and fire "recovery-backup-changed" when it changes.

local st = require "util.stanza";
local jid_split = require "util.jid".split;
local jid_bare = require "util.jid".bare;
local cache = require "util.cache";
local sha256 = require "util.hashes".sha256;
local new_id = require "util.id".medium;

local host = module.host;
local bare_sessions = prosody.bare_sessions;
local xmlns_code = "urn:xmpp:recovery-code:0";
local max_protocols = 50;

-- { id, marks = { [protocol] = { code, hash } } }
-- The hash is that of the backup that was marked, so that a mark ends by itself when another
-- backup is stored. Backups that another service keeps have none.
local store = module:open_store("recovery_code");

module:hook("account-disco-info", function (event)
	local reply = event.reply or event.stanza;
	if not reply.attr.to or jid_bare(reply.attr.to) == reply.attr.from then reply:tag("feature", { var = xmlns_code }):up(); end
end);

local function load(username)
	local data, err = store:get(username);
	if err then error("Could not read the recovery code list of "..username..": "..tostring(err)); end
	data = data or {};
	data.marks = data.marks or {};
	return data;
end

local function save(username, data)
	local ok, err = store:set(username, data);
	if not ok then error("Could not store the recovery code list of "..username..": "..tostring(err)); end
end

local function stored_backups(username)
	local backups = {};
	module:fire_event("recovery-backups", { username = username, backups = backups });
	return backups;
end

local function list_element(username, data)
	local backups, codes = stored_backups(username), {};
	for protocol, text in pairs(backups) do
		local mark = data.marks[protocol];
		if text then codes[protocol] = mark and mark.hash == sha256(text, true) and mark.code or false; end
	end
	for protocol, mark in pairs(data.marks) do
		if backups[protocol] == nil then codes[protocol] = mark.code; end
	end
	local order = {};
	for protocol in pairs(codes) do order[#order+1] = protocol; end
	table.sort(order);
	local el = st.stanza("code", { xmlns = xmlns_code, id = data.id });
	for _, protocol in ipairs(order) do
		el:tag("backup", { protocol = protocol, code = codes[protocol] or nil }):up();
	end
	return el;
end

-- What the clients of an account were told last
local told = cache.new(10000);

local function notify(username, origin)
	local before = told:get(username);
	if not before then return; end -- nobody has asked
	local el = list_element(username, load(username));
	local text = tostring(el);
	if text == before then return; end
	told:set(username, text);
	local bare = username.."@"..host;
	local user = bare_sessions[bare];
	for _, session in pairs(user and user.sessions or {}) do
		if session.recovery_code_interested and session ~= origin then
			session.send(st.message({ type = "headline", from = bare, to = session.full_jid, id = new_id() }):add_child(st.clone(el)));
		end
	end
end

module:hook("recovery-backup-changed", function (event)
	local ok, err = pcall(notify, event.username, event.origin);
	if not ok then module:log("error", "Could not announce a changed backup: %s", err); end
end);

local function is_code_id(id) return id ~= nil and #id == 32 and id:match("^[0-9a-f]+$") ~= nil; end

local function refuse(event, err_type, condition, text, child)
	local reply = st.error_reply(event.stanza, err_type, condition, text);
	if child then reply:add_child(child); end
	event.origin.send(reply);
	return true;
end

local function conflict(event, username, data)
	return refuse(event, "cancel", "conflict", nil, list_element(username, data));
end

local function handle_get(event, username)
	event.origin.recovery_code_interested = true;
	local el = list_element(username, load(username));
	told:set(username, tostring(el));
	event.origin.send(st.reply(event.stanza):add_child(el));
	return true;
end

local function handle_set(event, username, el)
	local id, previous = el.attr.id, el.attr.previous;
	if not is_code_id(id) or previous and not is_code_id(previous) then return refuse(event, "modify", "bad-request", "Invalid code ID"); end
	local data = load(username);

	if not el:get_child("backup") then -- the ID of a new code
		if previous ~= data.id then return conflict(event, username, data); end
		data.id = id;
	else
		if id ~= data.id then return conflict(event, username, data); end
		local backups, count = stored_backups(username), 0;
		for backup in el:childtags("backup") do
			local protocol = backup.attr.protocol;
			if not protocol or protocol == "" or #protocol > 255 then return refuse(event, "modify", "bad-request", "Invalid 'protocol'"); end
			local text = backups[protocol];
			if text ~= false then data.marks[protocol] = { code = id, hash = text and sha256(text, true) or nil }; end
		end
		for _ in pairs(data.marks) do count = count + 1; end
		if count > max_protocols then return refuse(event, "wait", "resource-constraint", "Too many protocols"); end
	end
	save(username, data);
	event.origin.send(st.reply(event.stanza));
	notify(username, event.origin);
	return true;
end

module:hook("iq/bare", function (event)
	local origin, stanza = event.origin, event.stanza;
	local el = stanza.tags[1];
	if stanza.attr.type ~= "get" and stanza.attr.type ~= "set" or not el or el.attr.xmlns ~= xmlns_code then return; end
	local username = stanza.attr.to and jid_split(stanza.attr.to) or origin.username;
	if origin.type ~= "c2s" or origin.username ~= username or origin.host ~= host then return refuse(event, "auth", "forbidden"); end
	if el.name ~= "code" then return refuse(event, "cancel", "feature-not-implemented"); end
	local ok, result = pcall(stanza.attr.type == "get" and handle_get or handle_set, event, username, el);
	if ok then return result; end
	module:log("error", "%s", result);
	return refuse(event, "wait", "internal-server-error");
end, 1);

module:hook_global("user-deleted", function (event)
	if event.host ~= host then return; end
	store:set(event.username, nil);
	told:set(event.username, nil);
end);
