-- Account-Based Group Chat (urn:xmpp:groups:1), account server
--
-- Keeps the list of an account's spaces and their channels, receives and archives
-- the entries, fetches what is missing, and answers for the account. Load it on a
-- VirtualHost.
--
-- Each space has a log, and each private channel has one of its own. A log is
-- named by its address: the bare JID of the space, or the full JID of the channel.

local st = require "util.stanza";
local jid_bare = require "util.jid".bare;
local jid_split = require "util.jid".split;
local jid_prep = require "util.jid".prep;
local jid_resource = require "util.jid".resource;
local datetime = require "util.datetime";
local dataform = require "util.dataforms".new;
local rsm = require "util.rsm";
local promise = require "util.promise";
local throttle = require "util.throttle";
local cache = require "util.cache";
local rostermanager = require "core.rostermanager";
local user_exists = require "core.usermanager".user_exists;
local new_id = require "util.id".medium;
local now = os.time;

local host = module.host;
local bare_sessions = prosody.bare_sessions;

local xmlns_groups = "urn:xmpp:groups:1";
local xmlns_mls = "urn:xmpp:mls:0";
local xmlns_mam = "urn:xmpp:mam:2";
local xmlns_sid = "urn:xmpp:sid:0";
local xmlns_forward = "urn:xmpp:forward:0";
local xmlns_retract = "urn:xmpp:message-retract:1";
local xmlns_hints = "urn:xmpp:hints";

module:depends("mls");
module:depends("mam");

local request_timeout = module:get_option_number("account_groups_timeout", 60);
local offers_per_hour = module:get_option_number("account_groups_offers_per_hour", 20);
local max_invitations = module:get_option_number("account_groups_max_invitations", 100);

local store = module:open_store("account_spaces");
local seq_store = module:open_store("account_space_seq"); -- by user: { [address of the log] = last number }
local expiry_store = module:open_store("account_space_expiry"); -- by user: { [space] = time of the first message that expires }
local archive = module:open_store(module:get_option_string("archive_store", "archive"), "archive");

module:hook("account-disco-info", function (event)
	(event.reply or event.stanza):tag("feature", { var = "urn:xmpp:groups:account:1" }):up();
end);

-- State ------------------------------------------------------------------------

-- { ver = n, spaces = { [jid] = { status, type, details (the encrypted info), inviter, expires, ver, time,
--     version (of the space's log, up to which the channels are known),
--     channels = { [id] = { details, version (private ones only), and the attributes } } } },
--   gone = { [jid] = ver }, leaving = { [jid] = true } }
local function load(username)
	local data = store:get(username) or {};
	data.ver = data.ver or 0;
	data.spaces, data.gone, data.leaving = data.spaces or {}, data.gone or {}, data.leaving or {};
	return data;
end

local function save(username, data)
	local ok, err = store:set(username, data);
	if not ok then error("Could not store the spaces of "..username..": "..tostring(err)); end
end

local channel_defaults = {
	private = "false", send = "member", admit = "admin", expire = "0";
};

local function space_element(jid, space)
	local el = st.stanza("space", { xmlns = xmlns_groups, jid = jid, status = space.status, type = space.type });
	if space.status == "invited" then
		el.attr.inviter = space.inviter;
		el.attr.expires = space.expires and datetime.datetime(space.expires);
	end
	if space.details then el:text_tag("details", space.details); end
	if space.status == "member" then
		local ids = {};
		for id in pairs(space.channels) do ids[#ids+1] = id; end
		table.sort(ids);
		for _, id in ipairs(ids) do
			local channel = space.channels[id];
			local attr = { id = id };
			for name in pairs(channel_defaults) do attr[name] = channel[name]; end
			el:tag("channel", attr);
			if channel.details then el:text_tag("details", channel.details); end
			el:up();
		end
	end
	return el;
end

local function interested_sessions(username)
	local list = {};
	local user = bare_sessions[username.."@"..host];
	for _, session in pairs(user and user.sessions or {}) do
		if session.spaces_interested then list[#list+1] = session; end
	end
	return list;
end

-- Tells the clients about one entry of the list
local function push(username, data, jid)
	local space = data.spaces[jid] or { status = "none" };
	local bare = username.."@"..host;
	for _, session in ipairs(interested_sessions(username)) do
		session.send(st.message({ type = "headline", from = bare, to = session.full_jid, id = new_id() })
			:tag("spaces", { xmlns = xmlns_groups, ver = ("%d"):format(data.ver), partial = "true" })
				:add_child(space_element(jid, space)));
	end
end

local function last_seq(username, address)
	return (seq_store:get(username) or {})[address];
end

local function set_seq(username, address, seq)
	local seqs = seq_store:get(username) or {};
	seqs[address] = seq;
	seq_store:set(username, next(seqs) and seqs or nil);
end

-- Adds, changes or (with nil) drops an entry
local function set_space(username, jid, space)
	local data = load(username);
	if not space and not data.spaces[jid] then return data; end
	data.ver = data.ver + 1;
	data.spaces[jid] = space;
	if space then
		space.ver = data.ver;
		if space.status == "member" then
			space.time, space.channels = space.time or now(), space.channels or {};
		end
		data.gone[jid] = nil;
	else
		data.gone[jid] = data.ver;
		local seqs = seq_store:get(username) or {};
		for address in pairs(seqs) do
			if jid_bare(address) == jid then seqs[address] = nil; end
		end
		seq_store:set(username, next(seqs) and seqs or nil);
	end
	save(username, data);
	push(username, data, jid);
	return data;
end

-- For changes that the clients don't get to see
local function store_space(username, jid, space)
	local data = load(username);
	data.spaces[jid] = space;
	save(username, data);
end

-- The entry of a space that the account is a member of, or nil
local function get_membership(username, jid)
	local space = load(username).spaces[jid];
	return space and space.status == "member" and space or nil;
end

local function drop_channel(space, username, jid, id)
	space.channels[id] = nil;
	set_seq(username, jid.."/"..id, nil);
end

-- Takes over the attributes of a <channel/> or <new-channel/> element. In a complete one,
-- those that are absent have their default value. Returns whether anything has changed.
local function update_channel(space, el, complete)
	local id = el.attr.id;
	if not id or #id > 32 or not id:match("^[a-z0-9]+$") then return false; end
	local channel = space.channels[id];
	local changed = channel == nil;
	if not channel then
		if not complete then return false; end
		channel = {};
		space.channels[id] = channel;
	end
	for name, default in pairs(channel_defaults) do
		local value = el.attr[name];
		if value or complete then
			if name == "private" then value = (value == "1" or value == "true") and "true" or nil; end
			if value == default then value = nil; end
			if channel[name] ~= value then channel[name], changed = value, true; end
		end
	end
	local details = el:get_child("details") or el:get_child("details", xmlns_groups);
	if details or complete then
		local value = details and details:get_text() or nil;
		if value == "" then value = nil; end
		if channel.details ~= value then channel.details, changed = value, true; end
	end
	return changed;
end

-- Drops invitations that have ended (section 9.7)
local function drop_expired(username)
	for jid, space in pairs(load(username).spaces) do
		if space.status == "invited" and space.expires and space.expires <= now() then set_space(username, jid, nil); end
	end
end

-- Errors -------------------------------------------------------------------------

local function fail(origin, stanza, err_type, condition, text)
	origin.send(st.error_reply(stanza, err_type, condition, text));
	return true;
end

-- Passes on the error of another server
local function fail_with(origin, stanza, e)
	if type(e) == "table" and e.condition then
		return fail(origin, stanza, e.type or "cancel", e.condition, e.text);
	end
	module:log("error", "%s", e);
	return fail(origin, stanza, "wait", "internal-server-error");
end

local function guard(handler)
	return function (event)
		local ok, result = xpcall(handler, function (e)
			return type(e) == "table" and e or debug.traceback(tostring(e), 2);
		end, event);
		if ok then return result; end
		return fail_with(event.origin, event.stanza, result);
	end;
end

local function is_final(e)
	local condition = type(e) == "table" and e.condition;
	return condition == "item-not-found" or condition == "forbidden" or condition == "gone";
end

local function send_iq(username, to, iq_type, child)
	return module:send_iq(st.iq({ type = iq_type, from = username.."@"..host, to = to, id = new_id() }):add_child(child),
		nil, request_timeout):next(function (event)
			local reply = event.stanza;
			if reply.attr.type ~= "error" then return reply; end
			-- Replies from a host on this server end up here even if they are errors
			local err_type, condition, text = reply:get_error();
			return promise.reject({ type = err_type, condition = condition, text = text });
		end);
end

local function get_child(el, name)
	for _, child in ipairs(el.tags) do
		if child.name == name and (child.attr.xmlns == nil or child.attr.xmlns == xmlns_groups) then return child; end
	end
end

-- What a space says about itself, which we pass on as it is
local function sealed(el)
	local child = get_child(el, "details");
	local text = child and child:get_text();
	return text and text ~= "" and #text <= 21884 and text or nil;
end

local function space_type(value)
	return (value == "groupchat" or value == "space") and value or nil;
end

-- Messages from spaces that an answer is outstanding for: they can arrive first.
-- By "user space", or "user service" while a space is being created.
local waiting = {};

local receive; -- function (username, stanza)
local check_space; -- function (username, jid)

local function wait_for(username, jid)
	local key = username.." "..jid;
	local w = waiting[key] or { count = 0, queue = {} };
	w.count = w.count + 1;
	waiting[key] = w;
	return function ()
		w.count = w.count - 1;
		if w.count > 0 then return; end
		waiting[key] = nil;
		for _, stanza in ipairs(w.queue) do
			if get_membership(username, jid_bare(stanza.attr.from)) then receive(username, stanza); end
		end
	end
end

local function waiting_for(username, jid)
	return waiting[username.." "..jid] or waiting[username.." "..select(2, jid_split(jid))];
end

module:hook("mls-authorize-claim", function (event)
	local space = load(event.username).spaces[event.from];
	if space then return space.status == "member" or waiting_for(event.username, event.from) ~= nil; end
	if waiting_for(event.username, event.from) then return true; end
end);

-- Receiving entries (section 11.3) -----------------------------------------------

local fetches = {}; -- by "user log": { queryid, results, buffer, tries }

-- The address of the log that an entry belongs to
local function log_of(stanza)
	local entry = stanza:get_child("entry", xmlns_groups);
	local from = stanza.attr.from;
	if entry and entry.attr.log == "channel" and jid_resource(from) then return from; end
	return jid_bare(from);
end

local function entry_seq(stanza)
	local entry = stanza:get_child("entry", xmlns_groups);
	return entry and tonumber(entry.attr.seq);
end

local function tombstone(stanza)
	local entry = stanza:get_child("entry", xmlns_groups);
	local copy = st.stanza("message", { type = "groupchat", id = stanza.attr.id, from = stanza.attr.from, to = stanza.attr.to })
		:tag("entry", { xmlns = xmlns_groups, seq = entry and entry.attr.seq, deleted = "true" }):up();
	local sid = stanza:get_child("stanza-id", xmlns_sid);
	if sid then copy:add_child(st.clone(sid)); end
	return copy;
end

local function has_content(stanza)
	return stanza:get_child("encrypted", xmlns_mls) or stanza:get_child("body");
end

-- Replaces archived messages for which test(stanza) holds
local function delete_archived(username, query, test)
	local found = {};
	local iter, err = archive:find(username, query);
	if not iter then module:log("warn", "Could not search archive of %s: %s", username, err); return; end
	for id, stanza, when in iter do
		if not st.is_stanza(stanza) then stanza = st.deserialize(stanza); end
		if test(stanza, when) then found[#found+1] = { id, stanza }; end
	end
	local ids = {};
	for i, item in ipairs(found) do ids[i] = item[1]; end
	if #ids > 0 then module:fire_event("mls-cache-removed", { username = username, ids = ids }); end
	for _, item in ipairs(found) do
		local ok, set_err = archive:set(username, item[1], tombstone(item[2]));
		if not ok then module:log("warn", "Could not delete message from archive of %s: %s", username, set_err); end
	end
end

local function names_account(change, name, jid)
	for _, el in ipairs(change.tags) do
		if el.name == name and el.attr.jid == jid then return true; end
	end
	return false;
end

-- Whether the audience in a <channel/> element contains the account, and since when
local function in_audience(el, jid)
	for _, account in ipairs(el.tags) do
		if account.name == "account" and account.attr.jid == jid then return true, tonumber(account.attr.since); end
	end
	return false;
end

-- Whether an entry is the one that let the account in, so that nothing before it is missing
local function lets_in(stanza, jid)
	local change = get_child(stanza:get_child("entry", xmlns_groups), "change");
	if not change then return false; end
	if names_account(change, "add", jid) or names_account(change, "admit", jid) then return true; end
	for _, el in ipairs(change.tags) do
		if el.name == "new-channel" and in_audience(el, jid) then return true; end
	end
	return false;
end

-- Keeps the list up to date with a change
local function apply_change(username, address, entry, change)
	local jid, channel_id = jid_bare(address), jid_resource(address);
	local space = get_membership(username, jid);
	local version = tonumber(entry.attr.version);
	if not space or not version then return; end -- those without a number are for admins only
	-- Entries that were fetched later can be older than the state that we know
	local known = space.version;
	if channel_id then known = space.channels[channel_id] and space.channels[channel_id].version; end
	if known and version <= known then return; end

	local changed = false;
	for _, el in ipairs(change.tags) do
		if channel_id then
			if (el.name == "new-channel" or el.name == "channel") and el.attr.id == channel_id then
				-- With the audience, it is complete
				changed = update_channel(space, el, (in_audience(el, username.."@"..host))) or changed;
			end
		elseif el.name == "details" then
			local text = el:get_text();
			text = text and text ~= "" and text or nil;
			if space.details ~= text then space.details, changed = text, true; end
		elseif el.name == "policy" then
			local kind = space_type(el.attr.type);
			if kind and space.type ~= kind then space.type, changed = kind, true; end
		elseif el.name == "new-channel" or el.name == "channel" then
			changed = update_channel(space, el, el.name == "new-channel") or changed;
		elseif el.name == "delete-channel" and space.channels[el.attr.id or ""] then
			drop_channel(space, username, jid, el.attr.id);
			changed = true;
		end
	end
	if not channel_id then
		space.version = version;
	elseif space.channels[channel_id] then
		space.channels[channel_id].version = version;
	end
	(changed and set_space or store_space)(username, jid, space);
end

-- Tells the space how far we have stored a log, which it then need not keep any more (section 11.5)
local stored_delay = module:get_option_number("account_groups_stored_delay", 5);
local stored_interval = module:get_option_number("account_groups_stored_interval", 60);
local stored_timers, stored_at = {}, cache.new(10000);

local function confirm_stored(username, address)
	local key = username.." "..address;
	if stored_timers[key] then return; end
	stored_timers[key] = true;
	local delay = math.max(stored_delay, (stored_at:get(key) or 0) + stored_interval - now());
	module:add_timer(delay, function ()
		stored_timers[key] = nil;
		local seq = last_seq(username, address);
		if not seq or not get_membership(username, jid_bare(address)) then return; end
		stored_at:set(key, now());
		module:send(st.message({ type = "normal", id = new_id(), from = username.."@"..host, to = address })
			:tag("stored", { xmlns = xmlns_groups, seq = ("%d"):format(seq) }):up()
			:tag("no-store", { xmlns = xmlns_hints }));
	end);
end

-- Archives and delivers an entry by sending it through the normal processing again
local processing = false;
local function process(username, stanza, seq)
	local address = log_of(stanza);
	local jid = jid_bare(address);
	if seq then set_seq(username, address, seq); end
	local entry = stanza:get_child("entry", xmlns_groups);
	local change = get_child(entry, "change");
	if change then apply_change(username, address, entry, change); end
	if tonumber(entry.attr.expire) and seq then
		local expiry = expiry_store:get(username) or {};
		if not expiry[jid] then
			expiry[jid] = now();
			expiry_store:set(username, expiry);
		end
	end
	local retract = stanza:get_child("retract", xmlns_retract);
	if retract and retract.attr.id and retract:get_child("moderated", "urn:xmpp:message-moderate:1") then
		delete_archived(username, { with = jid }, function (message)
			local sid = message:get_child_with_attr("stanza-id", xmlns_sid, "by", address);
			return sid and sid.attr.id == retract.attr.id and message.attr.from == stanza.attr.from and has_content(message);
		end);
	end
	processing = true;
	local ok, err = pcall(module.fire_event, module, "message/bare", { origin = prosody.hosts[host], stanza = stanza, spaces_checked = true });
	processing = false;
	if not ok then error(err, 0); end
	if seq then confirm_stored(username, address); end
	-- Who has joined learns of the channels from the state
	if change and address == jid and names_account(change, "add", username.."@"..host) then
		local space = get_membership(username, jid);
		if space and next(space.channels) == nil then check_space(username, jid); end
	end
end

local fetch;

-- Processes what is in the buffer. Gaps up to the number 'skip' are final, others are fetched.
local function drain(username, address, buffer, skip)
	local order = {};
	for seq in pairs(buffer) do order[#order+1] = seq; end
	table.sort(order);
	local jid, lost = jid_bare(address), false;
	for _, seq in ipairs(order) do
		local last = last_seq(username, address);
		if not get_membership(username, jid) then return; end
		local stanza = buffer[seq];
		if last and seq > last + 1 and not lets_in(stanza, username.."@"..host) then
			if last + 1 > (skip or 0) then return fetch(username, address, buffer); end
			module:log("warn", "Entries %d to %d of %s are lost for %s", last + 1, seq - 1, address, username);
			lost = true;
		end
		buffer[seq] = nil;
		if not last or seq > last then process(username, stanza, seq); end
	end
	local space = lost and get_membership(username, jid);
	if space then
		-- There may have been changes to the channels, so the full state is needed
		space.version = nil;
		store_space(username, jid, space);
		check_space(username, jid);
	end
end

-- Fetches the entries before the first one in the buffer, or up to 'last'
function fetch(username, address, buffer, last)
	local key = username.." "..address;
	local f = fetches[key];
	if f then
		for seq, stanza in pairs(buffer) do f.buffer[seq] = stanza; end
		return;
	end
	local first = (last_seq(username, address) or 0) + 1;
	if not last then
		for seq in pairs(buffer) do
			if not last or seq - 1 < last then last = seq - 1; end
		end
	end
	f = { queryid = new_id(), results = {}, buffer = buffer, tries = 0 };
	fetches[key] = f;
	module:log("info", "Fetching entries %d to %d of %s for %s", first, last, address, username);

	local function finish()
		fetches[key] = nil;
		for seq, stanza in pairs(f.results) do f.buffer[seq] = f.buffer[seq] or stanza; end
		-- What the space didn't return does not exist any more
		drain(username, address, f.buffer, last);
		for _, stanza in ipairs(f.after or {}) do
			if get_membership(username, jid_bare(address)) then process(username, stanza); end
		end
	end

	local function query(from)
		local el = st.stanza("query", { xmlns = xmlns_mam, queryid = f.queryid })
			:tag("x", { xmlns = "jabber:x:data", type = "submit" })
				:tag("field", { var = "FORM_TYPE", type = "hidden" }):text_tag("value", xmlns_mam):up()
				:tag("field", { var = "{"..xmlns_groups.."}first-seq" }):text_tag("value", ("%d"):format(from)):up()
				:tag("field", { var = "{"..xmlns_groups.."}last-seq" }):text_tag("value", ("%d"):format(last)):up():up();
		send_iq(username, address, "set", el):next(function (reply)
			local fin = reply:get_child("fin", xmlns_mam);
			local highest = from - 1;
			for seq in pairs(f.results) do if seq > highest then highest = seq; end end
			if fin and fin.attr.complete ~= "true" and fin.attr.complete ~= "1" and highest >= from and highest < last then
				return query(highest + 1);
			end
			finish();
		end):next(nil, function (e)
			f.tries = f.tries + 1;
			module:log("warn", "Could not fetch entries of %s for %s: %s", address, username, type(e) == "table" and e.condition or e);
			if is_final(e) or f.tries >= 5 then return finish(); end
			module:add_timer(30 * f.tries, function () query(from); end);
		end);
	end
	query(first);
end

-- Messages without a number say after which entry they were sent. They must not overtake it.
local function receive_unnumbered(username, stanza)
	local entry = stanza:get_child("entry", xmlns_groups);
	local after = tonumber(entry.attr.after);
	local address = log_of(stanza);
	local last = last_seq(username, address);
	if not after or not last or after <= last then return process(username, stanza); end
	if stanza:get_child("no-store", xmlns_hints) then return; end
	local f = fetches[username.." "..address];
	if not f then
		fetch(username, address, {}, after);
		f = fetches[username.." "..address];
	end
	if not f then return; end
	f.after = f.after or {};
	if #f.after < 100 then table.insert(f.after, stanza); end
end

function receive(username, stanza)
	local seq = entry_seq(stanza);
	if not seq then return receive_unnumbered(username, stanza); end
	local address, me = log_of(stanza), username.."@"..host;
	local last = last_seq(username, address);
	if last and seq <= last then
		-- Received before. Our own message, repeated by the space because a client sent it
		-- twice, still confirms it to the clients.
		if stanza:get_child("entry", xmlns_groups).attr.actor == me then
			for _, session in ipairs(interested_sessions(username)) do session.send(stanza); end
		end
		return;
	end
	local f = fetches[username.." "..address];
	if f then
		f.buffer[seq] = stanza;
	elseif seq > (last or 0) + 1 and not lets_in(stanza, me) then
		fetch(username, address, { [seq] = stanza });
	else
		process(username, stanza, seq);
	end
end

module:hook("message/bare", function (event)
	local origin, stanza = event.origin, event.stanza;
	if event.spaces_checked then return; end
	local from, to = stanza.attr.from, stanza.attr.to;
	if not from or not to or not from:find("@", 1, true) then return; end
	local username = jid_split(to);

	-- Results of our own archive queries
	local f = fetches[username.." "..from];
	local result = f and stanza:get_child("result", xmlns_mam);
	if result then
		local forwarded = result.attr.queryid == f.queryid and result:get_child("forwarded", xmlns_forward);
		for _, message in ipairs(forwarded and forwarded.tags or {}) do
			if message.name == "message" and message.attr.from and log_of(message) == from and entry_seq(message) then
				message = st.clone(message);
				message.attr.xmlns, message.attr.to = nil, to;
				f.results[entry_seq(message)] = message;
			end
		end
		return true;
	end

	if stanza.attr.type ~= "groupchat" then return; end
	if not user_exists(username, host) then return; end
	local jid = jid_bare(from);
	if not get_membership(username, jid) then
		local w = waiting_for(username, jid);
		if not w then return fail(origin, stanza, "cancel", "item-not-found"); end
		if #w.queue < 1000 then table.insert(w.queue, st.clone(stanza)); end
		return true;
	end
	if stanza:get_child("entry", xmlns_groups) then
		receive(username, st.clone(stanza));
	else
		module:log("warn", "Message without entry from %s", from);
	end
	return true;
end, 1);

module:hook("archive-should-store", function (event)
	if not processing then return; end
	local stanza = event.stanza;
	event.reason = "space entry";
	if stanza:get_child("no-store", xmlns_hints) then return false; end
	return stanza:get_child("entry", xmlns_groups).attr.seq ~= nil or stanza:get_child("welcome", xmlns_mls) ~= nil
		or stanza:get_child("only-for", xmlns_groups) ~= nil;
end, 1);

-- After mod_mam, before the default routing
module:hook("message/bare", function (event)
	if not event.spaces_checked then return; end
	for _, session in ipairs(interested_sessions((jid_split(event.stanza.attr.to)))) do session.send(event.stanza); end
	return true;
end, -0.3);

-- Compares our list and our positions with those of the space (section 11.4)
local checks = {}; -- by "user space"
function check_space(username, jid)
	local key = username.." "..jid;
	local current = get_membership(username, jid);
	if checks[key] or not current then return; end
	checks[key] = true;
	local me = username.."@"..host;
	-- Without 'since', the reply has everything. The type may have been set without an entry.
	local since = next(current.channels) and current.type and current.version;
	send_iq(username, jid, "get", st.stanza("state", {
		xmlns = xmlns_groups, since = since and ("%d"):format(since) or nil;
	})):next(function (reply)
		local state = reply:get_child("state", xmlns_groups);
		local space = get_membership(username, jid);
		if not state or not space then return; end
		local complete = state.attr.since == nil;
		local changed = false;
		if complete then
			local details, policy = sealed(state), get_child(state, "policy");
			if details ~= space.details then space.details, changed = details, true; end
			local kind = policy and space_type(policy.attr.type);
			if kind and space.type ~= kind then space.type, changed = kind, true; end
			-- Otherwise, the changes are still to come as entries of the log
			space.version = tonumber(state.attr.version);
		end

		local positions = { { address = jid, last = tonumber(state.attr.seq) } };
		for member in state:childtags("member") do
			if member.attr.jid == me then positions[1].since = tonumber(member.attr.since); end
		end
		-- Private channels are in every reply, open ones only in a complete one
		local seen = {};
		for el in state:childtags("channel") do
			local id = el.attr.id or "";
			local private = el.attr.private == "true" or el.attr.private == "1";
			local mine, from = in_audience(el, me);
			if mine or not private then -- admins also see private channels that they can't read
				seen[id] = true;
				changed = update_channel(space, el, true) or changed;
				if private and space.channels[id] then
					space.channels[id].version = tonumber(el.attr.version);
					positions[#positions+1] = { address = jid.."/"..id, since = from, last = tonumber(el.attr.seq) };
				end
			end
		end
		for id, channel in pairs(space.channels) do
			if not seen[id] and (complete or channel.private) then
				drop_channel(space, username, jid, id);
				changed = true;
			end
		end
		(changed and set_space or store_space)(username, jid, space);

		for _, p in ipairs(positions) do
			if last_seq(username, p.address) then confirm_stored(username, p.address); end
			-- Our first entry is the one that let us in
			if not last_seq(username, p.address) and p.since then set_seq(username, p.address, p.since - 1); end
			local last = last_seq(username, p.address);
			if last and p.last and last < p.last and not fetches[username.." "..p.address] then
				fetch(username, p.address, {}, p.last);
			end
		end
	end):next(function () checks[key] = nil; end, function (e)
		checks[key] = nil;
		if is_final(e) and e.condition ~= "gone" then
			local space = get_membership(username, jid);
			-- Between an accepted offer and the first entry, the space does not know us yet
			if space and (space.time or 0) < now() - 3600 and not waiting_for(username, jid) then
				module:log("info", "%s is not a member of %s any more", username, jid);
				set_space(username, jid, nil);
			end
			return;
		end
		module:log("info", "Could not check %s for %s: %s", jid, username, type(e) == "table" and e.condition or e);
	end);
end

-- The archive of a single channel (section 11.3)
--
-- mod_mam stores and searches messages by the bare JID, so it would return all channels of
-- the space. For the address of a channel, the messages are therefore picked out here.
local channel_query_form = dataform {
	{ name = "FORM_TYPE", type = "hidden", value = xmlns_mam };
	{ name = "with", type = "jid-single" };
	{ name = "start", type = "text-single", datatype = "xs:dateTime" };
	{ name = "end", type = "text-single", datatype = "xs:dateTime" };
	{ name = "before-id", type = "text-single" };
	{ name = "after-id", type = "text-single" };
	{ name = "ids", type = "list-multi" };
};
local max_results = module:get_option_number("max_archive_query_results", 50);

module:hook("iq-set/self/"..xmlns_mam..":query", function (event)
	local origin, stanza = event.origin, event.stanza;
	local query = stanza.tags[1];
	local form = query:get_child("x", "jabber:x:data");
	if not form then return; end
	local fields = channel_query_form:data(form);
	local address = fields and fields.with;
	local jid = address and jid_resource(address) and jid_bare(address);
	if not jid then return; end
	local data = load(origin.username);
	if not data.spaces[jid] and not data.gone[jid] then return; end -- not a space

	origin.mam_requested = true;
	local set = rsm.get(query) or {};
	local max = math.min(set.max or 20, max_results);
	local reverse = set.before and true or false;
	local before = type(set.before) == "string" and set.before or fields["before-id"];
	local after = set.after or fields["after-id"];
	local results, more, step = {}, false, 200;
	repeat
		local iter, err = archive:find(origin.username, {
			with = jid, start = fields.start, ["end"] = fields["end"], ids = fields.ids;
			before = before, after = after, reverse = reverse, limit = step;
		});
		if not iter then
			if err == "item-not-found" then return fail(origin, stanza, "modify", err); end
			return fail(origin, stanza, "cancel", "internal-server-error");
		end
		local count, last = 0, nil;
		for id, message, when in iter do
			count, last = count + 1, id;
			if not st.is_stanza(message) then message = st.deserialize(message); end
			if message.attr.from == address and not more then
				if #results == max then more = true; else results[#results+1] = { id, message, when }; end
			end
		end
		if reverse then before = last; else after = last; end
	until more or count < step or fields.ids

	local first, last = results[1], results[#results];
	if reverse then first, last = last, first; end
	local flip = reverse;
	if query:get_child("flip-page") then flip = not flip; end
	for i = 1, #results do
		local item = results[flip and #results + 1 - i or i];
		local message = st.clone(item[2]);
		message.attr.xmlns = "jabber:client";
		origin.send(st.message({ to = stanza.attr.from, from = stanza.attr.to })
			:tag("result", { xmlns = xmlns_mam, queryid = query.attr.queryid, id = item[1] })
				:tag("forwarded", { xmlns = xmlns_forward })
					:tag("delay", { xmlns = "urn:xmpp:delay", stamp = datetime.datetime(math.floor(item[3])) }):up()
					:add_child(message));
	end
	origin.send(st.reply(stanza)
		:tag("fin", { xmlns = xmlns_mam, complete = not more and "true" or nil })
			:add_child(rsm.generate { first = first and first[1], last = last and last[1] }));
	return true;
end, 1);

local function each_member(callback)
	local users = {};
	for username in store:users() do users[#users+1] = username; end
	for _, username in ipairs(users) do
		for jid, space in pairs(load(username).spaces) do
			if space.status == "member" then callback(username, jid, space); end
		end
	end
end

local check_queue = {};
local function check_all(domain)
	local idle = #check_queue == 0;
	each_member(function (username, jid)
		if not domain or select(2, jid_split(jid)) == domain then table.insert(check_queue, { username, jid }); end
	end);
	if not idle or #check_queue == 0 then return; end
	module:add_timer(1, function ()
		for _ = 1, 20 do
			local item = table.remove(check_queue);
			if not item then return; end
			check_space(item[1], item[2]);
		end
		return #check_queue > 0 and 1 or nil;
	end);
end
module:add_timer(module:get_option_number("account_groups_startup_check", 30), function () check_all(); end);
module:daily("Look for missing space entries", function () check_all(); end);

local recently_checked = cache.new(1000);
module:hook("s2sin-established", function (event)
	local domain = event.session.from_host;
	if not domain or (recently_checked:get(domain) or 0) > now() - 300 then return; end
	recently_checked:set(domain, now());
	module:add_timer(5, function () check_all(domain); end);
end);

-- Requests from clients (section 9) -------------------------------------------------

local client = {};

client["get:spaces"] = function (origin, stanza, username, el)
	origin.spaces_interested = true;
	drop_expired(username);
	local data = load(username);
	local known = tonumber(el.attr.ver);
	local partial = known and known <= data.ver and known > 0;
	local list = st.stanza("spaces", { xmlns = xmlns_groups, ver = ("%d"):format(data.ver), partial = partial and "true" or nil });
	for jid, space in pairs(data.spaces) do
		if not partial or space.ver > known then list:add_child(space_element(jid, space)); end
	end
	if partial then
		for jid, ver in pairs(data.gone) do
			if ver > known then list:add_child(space_element(jid, { status = "none" })); end
		end
	end
	origin.send(st.reply(stanza):add_child(list));
end

client["set:create"] = function (origin, stanza, username, el)
	local service = jid_prep(el.attr.service);
	if not service or service:find("[@/]") then return fail(origin, stanza, "modify", "bad-request", "Invalid service"); end
	local request = st.clone(el);
	request.attr.service = nil;
	local done = wait_for(username, service);
	send_iq(username, service, "set", request):next(function (reply)
		local created = reply:get_child("created", xmlns_groups);
		local jid = created and jid_prep(created.attr.jid);
		if not jid or select(2, jid_split(jid)) ~= service or not jid:find("@", 1, true) or jid_resource(jid) then
			return promise.reject({ type = "cancel", condition = "undefined-condition", text = "Invalid reply from the group service" });
		end
		local policy, channel_count = get_child(el, "policy"), 0;
		for _ in el:childtags("channel") do channel_count = channel_count + 1; end
		local space = { status = "member", details = sealed(el), channels = {} };
		space.type = policy and space_type(policy.attr.type) or channel_count == 0 and "groupchat" or "space";
		-- The result has the IDs in the order of the request
		local requested, n = {}, 0;
		for channel in el:childtags("channel") do requested[#requested+1] = channel; end
		for channel in created:childtags("channel") do
			n = n + 1;
			local attr = { id = channel.attr.id };
			for key in pairs(channel_defaults) do attr[key] = requested[n] and requested[n].attr[key]; end
			local element = st.stanza("channel", attr);
			local details = requested[n] and get_child(requested[n], "details");
			if details then element:text_tag("details", details:get_text()); end
			update_channel(space, element, true);
		end
		set_space(username, jid, space);
		origin.send(st.reply(stanza):add_child(st.clone(created)));
	end):next(nil, function (e) fail_with(origin, stanza, e); end):next(done, done);
end

client["set:accept"] = function (origin, stanza, username, el)
	drop_expired(username);
	local jid = jid_prep(el.attr.space);
	local space = jid and load(username).spaces[jid];
	if not space or space.status ~= "invited" then return fail(origin, stanza, "cancel", "item-not-found"); end
	local done = wait_for(username, jid);
	send_iq(username, jid, "set", st.stanza("accept", { xmlns = xmlns_groups })):next(function ()
		set_space(username, jid, { status = "member", details = space.details, type = space.type });
		origin.send(st.reply(stanza));
		done();
		check_space(username, jid);
	end):next(nil, function (e)
		if is_final(e) then set_space(username, jid, nil); end -- withdrawn or expired
		done();
		fail_with(origin, stanza, e);
	end);
end

client["set:decline"] = function (origin, stanza, username, el)
	local jid = jid_prep(el.attr.space);
	local space = jid and load(username).spaces[jid];
	if not space or space.status ~= "invited" then return fail(origin, stanza, "cancel", "item-not-found"); end
	set_space(username, jid, nil);
	origin.send(st.reply(stanza));
end

client["set:join"] = function (origin, stanza, username, el)
	local jid = jid_prep(el.attr.space);
	if not jid or not jid:find("@", 1, true) or jid_resource(jid) then return fail(origin, stanza, "modify", "bad-request"); end
	local before = load(username).spaces[jid];
	if before and before.status == "member" then
		origin.send(st.reply(stanza):tag("joined", { xmlns = xmlns_groups, status = "member" }));
		return;
	end
	local done = wait_for(username, jid);
	send_iq(username, jid, "set", st.stanza("join", { xmlns = xmlns_groups, token = el.attr.token })):next(function (reply)
		local joined = reply:get_child("joined", xmlns_groups);
		local status = joined and joined.attr.status == "member" and "member" or "requested";
		local current = load(username).spaces[jid];
		if not (current and current.status == "member") then -- may have been approved already
			set_space(username, jid, { status = status, details = before and before.details, type = before and before.type });
		end
		origin.send(st.reply(stanza):tag("joined", { xmlns = xmlns_groups, status = status }));
		done();
		if status == "member" then check_space(username, jid); end
	end):next(nil, function (e)
		done();
		fail_with(origin, stanza, e);
	end);
end

local function send_leave(username, jid)
	send_iq(username, jid, "set", st.stanza("leave", { xmlns = xmlns_groups })):next(function () return true; end, is_final):next(function (done)
		if not done then return; end
		local data = load(username);
		data.leaving[jid] = nil;
		save(username, data);
	end):next(nil, function (e) module:log("error", "Leaving %s: %s", jid, e); end);
end

local function leave(username, jid)
	local data = set_space(username, jid, nil);
	data.leaving[jid] = true;
	save(username, data);
	send_leave(username, jid);
end

client["set:leave"] = function (origin, stanza, username, el)
	local jid = jid_prep(el.attr.space);
	if not jid or not load(username).spaces[jid] then return fail(origin, stanza, "cancel", "item-not-found"); end
	origin.send(st.reply(stanza));
	leave(username, jid);
end

module:hourly("Repeat departures from spaces", function ()
	local users = {};
	for username in store:users() do users[#users+1] = username; end
	for _, username in ipairs(users) do
		for jid in pairs(load(username).leaving) do send_leave(username, jid); end
	end
end);

-- Requests from spaces ---------------------------------------------------------------

local from_space = {};

local offer_throttles = cache.new(10000);

local function is_blocked(username, jid)
	local list = module:open_store("blocklist"):get(username);
	if not list then return false; end
	local _, domain = jid_split(jid);
	return list[jid] or list[domain] or false;
end

local function trusts(username, inviter)
	if inviter == username.."@"..host then return true; end
	local allowed = module:fire_event("contact-permission", { username = username, jid = inviter, flag = "groups" });
	if allowed ~= nil then return allowed; end
	local roster = rostermanager.load_roster(username, host);
	local item = roster and roster[inviter];
	return item and (item.subscription == "both" or item.subscription == "to");
end

from_space["set:offer"] = function (origin, stanza, username, el)
	local jid = stanza.attr.from;
	local data = load(username);
	local space = data.spaces[jid];
	local inviter = jid_prep(el.attr.inviter);
	inviter = inviter and jid_bare(inviter);
	local function reply(status)
		origin.send(st.reply(stanza):tag("offered", { xmlns = xmlns_groups, status = status }));
	end
	if is_blocked(username, jid) or inviter and is_blocked(username, inviter) then return reply("pending"); end
	-- A user who wants no contact from strangers doesn't see their invitations
	if not space and inviter
	and module:fire_event("contact-permission", { username = username, jid = inviter, flag = "refused" }) then
		return reply("pending");
	end

	local details, kind = sealed(el), space_type(el.attr.type);
	if space and space.status == "member" then
		return reply("accepted");
	elseif space and space.status == "requested" or inviter and trusts(username, inviter) then
		data.leaving[jid] = nil;
		save(username, data);
		set_space(username, jid, { status = "member", details = details, type = kind });
		return reply("accepted");
	end

	local limit = offer_throttles:get(username);
	if not limit then
		limit = throttle.create(offers_per_hour, 3600);
		offer_throttles:set(username, limit);
	end
	local expires = datetime.parse(el.attr.expires or "");
	if expires and expires <= now() then return reply("pending"); end
	local count = 0;
	for _, g in pairs(data.spaces) do if g.status == "invited" then count = count + 1; end end
	if not space and (count >= max_invitations or not limit:poll(1)) then
		module:log("info", "Discarded an invitation of %s to %s", username, jid);
	else
		set_space(username, jid, { status = "invited", details = details, type = kind, inviter = inviter, expires = expires });
	end
	return reply("pending");
end

from_space["set:removed"] = function (origin, stanza, username, el)
	local jid, id = stanza.attr.from, el.attr.channel;
	if not id then
		set_space(username, jid, nil);
	else
		local space = get_membership(username, jid);
		if space and space.channels[id] then
			drop_channel(space, username, jid, id);
			set_space(username, jid, space);
		end
	end
	origin.send(st.reply(stanza));
end

module:hook("iq/bare", guard(function (event)
	local origin, stanza = event.origin, event.stanza;
	local el = stanza.tags[1];
	if not el or el.attr.xmlns ~= xmlns_groups or (stanza.attr.type ~= "get" and stanza.attr.type ~= "set") then return; end
	local request = stanza.attr.type..":"..el.name;
	local username = stanza.attr.to and jid_split(stanza.attr.to) or origin.username;
	if not user_exists(username, host) then return fail(origin, stanza, "cancel", "item-not-found"); end

	if from_space[request] then
		if jid_resource(stanza.attr.from) or not stanza.attr.from:find("@", 1, true) then
			return fail(origin, stanza, "auth", "forbidden");
		end
		from_space[request](origin, stanza, username, el);
		return true;
	end
	if origin.type ~= "c2s" or origin.username ~= username or origin.host ~= host then
		return fail(origin, stanza, "auth", "forbidden");
	end
	if not client[request] then return fail(origin, stanza, "cancel", "feature-not-implemented"); end
	client[request](origin, stanza, username, el);
	return true;
end), 1);

-- Blocking a space's address amounts to leaving it (section 14)
module:hook("iq-set/self/urn:xmpp:blocking:block", function (event)
	local username = event.origin.username;
	local spaces = load(username).spaces;
	for item in event.stanza.tags[1]:childtags("item") do
		local jid = jid_prep(item.attr.jid);
		if jid and spaces[jid] then
			if spaces[jid].status == "invited" then set_space(username, jid, nil); else leave(username, jid); end
		end
	end
end, 1);

-- Maintenance --------------------------------------------------------------------------

module:hourly("Drop expired invitations to spaces", function ()
	local users = {};
	for username in store:users() do users[#users+1] = username; end
	for _, username in ipairs(users) do drop_expired(username); end
end);

-- Each entry says when it expires, so this also works for spaces that the user has left
module:hourly("Delete expired space messages", function ()
	local users = {};
	for username in expiry_store:users() do users[#users+1] = username; end
	for _, username in ipairs(users) do
		local expiry = expiry_store:get(username) or {};
		for jid, since in pairs(expiry) do
			local next_since;
			delete_archived(username, { with = jid, start = since - 1 }, function (message, when)
				local entry = message:get_child("entry", xmlns_groups);
				local expire = entry and has_content(message) and tonumber(entry.attr.expire);
				if not expire then return false; end
				if (datetime.parse(entry.attr.stamp or "") or when) + expire <= now() then return true; end
				next_since = next_since or when;
				return false;
			end);
			expiry[jid] = next_since;
		end
		expiry_store:set(username, next(expiry) and expiry or nil);
	end
end);

module:hook_global("user-deleted", function (event)
	if event.host ~= host then return; end
	for jid in pairs(load(event.username).spaces) do
		send_iq(event.username, jid, "set", st.stanza("leave", { xmlns = xmlns_groups })):next(nil, function () end);
	end
	store:set(event.username, nil);
	seq_store:set(event.username, nil);
	expiry_store:set(event.username, nil);
end);
