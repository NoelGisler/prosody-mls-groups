-- The account server's cache of messages (MLS End-to-End Encryption, section 11)
-- and Server Delivery Receipts (urn:xmpp:server-receipts:0).
--
-- The messages themselves are in the archive of mod_mam. This keeps an index of
-- them: which devices still have to confirm each one, and what has to be
-- reported once one has. It does not do anything for accounts without devices.

local st = require "util.stanza";
local jid_bare = require "util.jid".bare;
local jid_split = require "util.jid".split;
local jid_resource = require "util.jid".resource;
local add_filter = require "util.filters".add_filter;
local rostermanager = require "core.rostermanager";
local user_exists = require "core.usermanager".user_exists;
local random = math.random;
local new_id = require "util.id".medium;
local now = os.time;

local host = module.host;
local bare_sessions = prosody.bare_sessions;

local xmlns_mls = "urn:xmpp:mls:0";
local xmlns_receipts = "urn:xmpp:server-receipts:0";
local xmlns_groups = "urn:xmpp:groups:1";
local xmlns_mam = "urn:xmpp:mam:2";
local xmlns_sid = "urn:xmpp:sid:0";
local xmlns_hints = "urn:xmpp:hints";
local xmlns_carbons = "urn:xmpp:carbons:2";
local xmlns_disco_info = "http://jabber.org/protocol/disco#info";

local cache_days = module:get_option_number("mls_cache_days", 30);
local stranger_limit = module:get_option_number("mls_cache_stranger_messages", 100);
local report_interval = module:get_option_number("mls_report_interval", 10);
local retry_for = 7 * 86400;
local max_tracked = 2000; -- unconfirmed entries of one log

local index_store = module:open_store("mls_cache");
-- by user: { n, items = { [id] = item }, gone = { [id] = { n, time } }, lost = { [device] = n },
--   logs = { [address] = { unconfirmed = { [seq] = true }, confirmed = { [device] = seq }, position, missing, refused } } }
local receipt_store = module:open_store("mls_receipts"); -- by user: { [sender] = { [message ID] = first time } }
local archive = module:open_store(module:get_option_string("archive_store", "archive"), "archive");

local lib = {};
local active_devices; -- function (username) -> { [id] = true }, any: whether there is any device at all

local function load_index(username)
	local index = index_store:get(username) or {};
	index.n = index.n or 0;
	index.items, index.gone, index.lost, index.logs = index.items or {}, index.gone or {}, index.lost or {}, index.logs or {};
	return index;
end

local function save_index(username, index)
	local ok, err = index_store:set(username, index);
	if not ok then module:log("error", "Could not store the cache index of %s: %s", username, err); end
end

local function roster_item(username, jid)
	local roster = rostermanager.load_roster(username, host);
	return roster and roster[jid];
end

-- What Contact Permissions says, or the roster as long as the account has no list
local function contact_may(username, jid, flag)
	local allowed = module:fire_event("contact-permission", { username = username, jid = jid, flag = flag });
	if allowed ~= nil then return allowed; end
	return roster_item(username, jid) ~= nil;
end

local function is_blocked(username, jid)
	local list = module:open_store("blocklist"):get(username);
	if not list then return false; end
	local _, domain = jid_split(jid);
	return list[jid] or list[domain] or false;
end

-- Takes a message out of the index. Devices that have not confirmed it will not get it.
local function forget(index, id, item)
	for device in pairs(item.wait or {}) do
		index.lost[device] = math.max(index.lost[device] or 0, item.n);
	end
	index.items[id] = nil;
	index.gone[id] = { n = item.n, time = item.time };
end

local function delete(username, index, id, item)
	local ok, err = archive:delete(username, { key = id });
	if not ok then module:log("warn", "Could not delete a message of %s from the cache: %s", username, err); return; end
	forget(index, id, item);
end

-- Whether every device that counts has it
local function complete(item, active)
	if not item.wait then return false; end -- there was no device when it arrived
	for device in pairs(item.wait) do
		if active[device] then return false; end
	end
	return true;
end

-- Applies the limit of time, and forgets devices that don't count any more
local function prune(username, index)
	local active = active_devices(username);
	local limit = now() - cache_days * 86400;
	local changed = false;
	for id, item in pairs(index.items) do
		if item.time < limit or complete(item, active) then
			delete(username, index, id, item);
			changed = true;
		end
	end
	for id, gone in pairs(index.gone) do
		if gone.time < limit then index.gone[id], changed = nil, true; end
	end
	return changed;
end

-- Receipts in one-on-one chats (section 7) ------------------------------------------------

local collecting = {}; -- by "user sender": a timer is running
local in_flight = require "util.cache".new(1000); -- stanza ID -> { username, to, ids, tries }

local send_receipts;

local function schedule_receipts(username, to, delay)
	local key = username.." "..to;
	if collecting[key] then return; end
	collecting[key] = true;
	module:add_timer(delay or 1 + random() * 4, function ()
		collecting[key] = nil;
		send_receipts(username, to);
	end);
end

function send_receipts(username, to)
	local all = receipt_store:get(username) or {};
	local waiting = all[to];
	if not waiting then return; end
	all[to] = nil;
	receipt_store:set(username, next(all) and all or nil);
	if is_blocked(username, to) then return; end
	local ids, times, limit = {}, {}, now() - retry_for;
	local function flush()
		if #ids == 0 then return; end
		local id = "sr-"..new_id();
		local message = st.message({ type = "normal", id = id, from = username.."@"..host, to = to })
			:tag("delivered", { xmlns = xmlns_receipts });
		for _, msg in ipairs(ids) do message:tag("message", { id = msg }):up(); end
		message:up():tag("store", { xmlns = xmlns_hints }):up();
		in_flight:set(id, { username = username, to = to, ids = times });
		module:send(message);
		ids, times = {}, {};
	end
	for msg, since in pairs(waiting) do
		if since > limit then
			ids[#ids+1], times[msg] = msg, since;
			if #ids == 100 then flush(); end
		end
	end
	flush();
end

local function queue_receipt(username, to, id)
	local all = receipt_store:get(username) or {};
	all[to] = all[to] or {};
	all[to][id] = all[to][id] or now();
	receipt_store:set(username, all);
	schedule_receipts(username, to);
end

local retries = {}; -- by "user sender": how often it has failed

local function receipt_failed(sent, stanza)
	local err_type, condition = stanza:get_error();
	if err_type ~= "wait" and condition ~= "remote-server-not-found" and condition ~= "remote-server-timeout" then return; end
	local all = receipt_store:get(sent.username) or {};
	all[sent.to] = all[sent.to] or {};
	for id, since in pairs(sent.ids) do all[sent.to][id] = since; end
	receipt_store:set(sent.username, all);
	local key = sent.username.." "..sent.to;
	retries[key] = math.min((retries[key] or 0) + 1, 8);
	schedule_receipts(sent.username, sent.to, 30 * 2 ^ retries[key]);
end

-- Receipts in spaces (section 8) -------------------------------------------------------

-- How far the account has got in a log, and what of that no device has confirmed
local function position_of(index, address, log, active)
	local position;
	for device, confirmed in pairs(log.confirmed or {}) do
		if active[device] then
			local reached = confirmed;
			for _, item in pairs(index.items) do
				if item.log == address and item.wait and item.wait[device] and item.seq <= reached then
					reached = item.seq - 1;
				end
			end
			if not position or reached > position then position = reached; end
		end
	end
	if not position then return nil; end
	local seqs = {};
	for seq in pairs(log.unconfirmed or {}) do
		if seq <= position then seqs[#seqs+1] = seq; end
	end
	table.sort(seqs);
	local ranges = {};
	for _, seq in ipairs(seqs) do
		local last = ranges[#ranges];
		if last and seq == last[2] + 1 then last[2] = seq; else ranges[#ranges+1] = { seq, seq }; end
	end
	while #ranges > 10 do -- the oldest ones are combined
		ranges[2][1] = ranges[1][1];
		table.remove(ranges, 1);
	end
	return position, ranges;
end

local reporting = {}; -- by "user address": a timer is running
local reported_at = require "util.cache".new(10000);
local supports = require "util.cache".new(1000); -- domain of a group service -> true

local function send_report(username, address)
	local index = load_index(username);
	local log = index.logs[address];
	if not log or (log.refused or 0) > now() - 86400 then return; end
	local position, ranges = position_of(index, address, log, (active_devices(username)));
	if not position or position < (log.position or 0) then return; end
	local missing = {};
	for i, range in ipairs(ranges) do missing[i] = ("%d-%d"):format(range[1], range[2]); end
	missing = table.concat(missing, " ");
	if position == log.position and missing == log.missing then return; end

	local function report()
		local id = "sr-"..new_id();
		local message = st.message({ type = "normal", id = id, from = username.."@"..host, to = address })
			:tag("delivered", { xmlns = xmlns_receipts, seq = ("%d"):format(position) });
		for _, range in ipairs(ranges) do
			message:tag("missing", { first = ("%d"):format(range[1]), last = ("%d"):format(range[2]) }):up();
		end
		message:up():tag("no-store", { xmlns = xmlns_hints }):up();
		local current = load_index(username);
		if not current.logs[address] then return; end
		current.logs[address].position, current.logs[address].missing = position, missing;
		save_index(username, current);
		reported_at:set(username.." "..address, now());
		in_flight:set(id, { username = username, address = address });
		module:send(message);
	end

	local _, domain = jid_split(address);
	if supports:get(domain) then return report(); end
	module:send_iq(st.iq({ type = "get", from = username.."@"..host, to = jid_bare(address), id = new_id() })
		:tag("query", { xmlns = xmlns_disco_info }), nil, 60):next(function (event)
			local query = event.stanza:get_child("query", xmlns_disco_info);
			for feature in query and query:childtags("feature") or function () end do
				if feature.attr.var == xmlns_receipts then
					supports:set(domain, true);
					return report();
				end
			end
		end):next(nil, function () end); -- the next report contains everything
end

local function schedule_report(username, address)
	local key = username.." "..address;
	if reporting[key] then return; end
	reporting[key] = true;
	local delay = math.max(1, (reported_at:get(key) or 0) + report_interval - now());
	module:add_timer(delay, function ()
		reporting[key] = nil;
		send_report(username, address);
	end);
end

local function report_refused(sent, stanza)
	local _, condition = stanza:get_error();
	local index = load_index(sent.username);
	local log = index.logs[sent.address];
	if not log then return; end
	log.position, log.missing = nil, nil; -- the next one contains everything
	if condition == "not-allowed" then log.refused = now(); end
	save_index(sent.username, index);
end

-- Adding and confirming ----------------------------------------------------------------

local function add(username, origin, stanza, id)
	local active, any = active_devices(username);
	if not any then return; end
	local me = username.."@"..host;
	local index = load_index(username);
	index.n = index.n + 1;
	local item = { n = index.n, time = now() };

	local single = stanza:get_child("single-device", xmlns_mls);
	local sender = origin and origin.type == "c2s" and origin.username == username and origin.host == host and origin.mls_device;
	if next(active) then
		item.wait = {};
		for device in pairs(active) do
			if device ~= sender and (not single or single.attr.id == device) then item.wait[device] = true; end
		end
	end

	local from = jid_bare(stanza.attr.from or me);
	local kind = stanza.attr.type or "normal";
	if kind == "groupchat" then
		local entry = stanza:get_child("entry", xmlns_groups);
		local seq = entry and tonumber(entry.attr.seq);
		if seq and item.wait then
			local address = from;
			if entry.attr.log == "channel" then address = stanza.attr.from; end
			item.log, item.seq = address, seq;
			local log = index.logs[address] or { unconfirmed = {}, confirmed = {} };
			index.logs[address] = log;
			if entry.attr.deleted ~= "true" then
				log.unconfirmed[seq] = true;
				if seq > max_tracked then log.unconfirmed[seq - max_tracked] = nil; end
			end
		end
	elseif (kind == "chat" or kind == "normal") and from ~= me then
		if not contact_may(username, from, "known") then item.stranger = true; end
		if stanza.attr.id and stanza:get_child("encrypted", xmlns_mls) and not stanza:get_child("no-store", xmlns_hints)
		and contact_may(username, from, "delivered") and not is_blocked(username, from) then
			item.receipt = { to = from, id = stanza.attr.id };
		end
	end
	index.items[id] = item;

	-- Strangers have a small limit of their own, so that they can't push out others
	if item.stranger then
		local list = {};
		for key, other in pairs(index.items) do
			if other.stranger then list[#list+1] = { id = key, item = other }; end
		end
		table.sort(list, function (a, b) return a.item.n < b.item.n; end);
		for i = 1, #list - stranger_limit do delete(username, index, list[i].id, list[i].item); end
	end

	-- The sender's device may be the only one
	if index.items[id] and complete(item, active) then delete(username, index, id, item); end
	save_index(username, index);
end

-- A device has acknowledged stanzas with these messages
local function confirm(username, device, ids)
	local active = active_devices(username);
	if not active[device] then return; end
	local index = load_index(username);
	local logs, changed = {}, false;
	for _, id in ipairs(ids) do
		local item = index.items[id];
		if item and item.wait and item.wait[device] then
			item.wait[device], changed = nil, true;
			if item.receipt then
				queue_receipt(username, item.receipt.to, item.receipt.id);
				item.receipt = nil;
			end
			local log = item.log and index.logs[item.log];
			if log then
				log.unconfirmed[item.seq] = nil;
				log.confirmed[device] = math.max(log.confirmed[device] or 0, item.seq);
				logs[item.log] = true;
			end
			if complete(item, active) then delete(username, index, id, item); end
		end
	end
	if not changed then return; end
	save_index(username, index);
	for address in pairs(logs) do schedule_report(username, address); end
end

-- What sessions are sent -----------------------------------------------------------------

-- The ID under which a stanza's message is in the cache, and the message
local function cached(stanza, bare)
	local result = stanza:get_child("result", xmlns_mam);
	local carbon = stanza:get_child("sent", xmlns_carbons) or stanza:get_child("received", xmlns_carbons);
	local wrapper = result or carbon;
	if wrapper then
		if stanza.attr.from and stanza.attr.from ~= bare then return; end -- another archive
		local forwarded = wrapper:get_child("forwarded", "urn:xmpp:forward:0");
		local inner = forwarded and forwarded:get_child("message", "jabber:client");
		if not inner then return; end
		if result then return result.attr.id, inner; end
		local sid = inner:get_child_with_attr("stanza-id", xmlns_sid, "by", bare);
		return sid and sid.attr.id, inner;
	end
	local sid = stanza:get_child_with_attr("stanza-id", xmlns_sid, "by", bare);
	return sid and sid.attr.id, stanza;
end

local function outgoing(stanza, session)
	if not st.is_stanza(stanza) or stanza.name ~= "message" then return stanza; end
	if stanza.attr.xmlns and stanza.attr.xmlns ~= "jabber:client" then return stanza; end
	local id, message = cached(stanza, session.username.."@"..session.host);
	if not message then return stanza; end
	-- A message for a single device goes to that device only
	local single = message:get_child("single-device", xmlns_mls);
	if single and single.attr.id ~= session.mls_device then return nil; end
	local queue = session.outgoing_stanza_queue;
	if id and queue and session.smacks and session.mls_device and not session.resending_unacked then
		-- mod_smacks counts it right after this
		session.mls_unconfirmed = session.mls_unconfirmed or {};
		session.mls_unconfirmed[queue:count_acked() + queue:count_unacked() + 1] = id;
	end
	return stanza;
end

local function watch(session) add_filter(session, "stanzas/out", outgoing, -998); end

local function acknowledged(session, h)
	local waiting = session.mls_unconfirmed;
	if not waiting or not h or not session.mls_device then return; end
	local ids = {};
	for n, id in pairs(waiting) do
		if n <= h then ids[#ids+1], waiting[n] = id, nil; end
	end
	if #ids > 0 then confirm(session.username, session.mls_device, ids); end
end

-- Hooks -----------------------------------------------------------------------------

function lib.setup(devices)
	active_devices = devices;

	local mam_days = module:get_option_string("archive_expires_after", "1w");
	if mam_days ~= ("%dd"):format(cache_days) then
		module:log("warn", "archive_expires_after is '%s', but mls_cache_days is %d. Set archive_expires_after = \"%dd\".",
			mam_days, cache_days, cache_days);
	end

	module:hook("account-disco-info", function (event)
		(event.reply or event.stanza):tag("feature", { var = xmlns_receipts }):up();
	end);

	module:hook("resource-bind", function (event) watch(event.session); end);
	for _, user in pairs(bare_sessions) do
		if user.host == host then
			for _, session in pairs(user.sessions) do watch(session); end
		end
	end

	for _, xmlns in ipairs { "urn:xmpp:sm:2", "urn:xmpp:sm:3" } do
		module:hook("stanza/"..xmlns..":a", function (event)
			if event.origin.type == "c2s" and event.origin.host == host then
				acknowledged(event.origin, tonumber(event.stanza.attr.h));
			end
		end, 1); -- before mod_smacks
	end
	module:hook("smacks-hibernation-end", function (event)
		local session = event.resumed;
		if not session or session.host ~= host then return; end
		watch(session); -- the filters are those of the new connection now
		acknowledged(session, session.outgoing_stanza_queue and session.outgoing_stanza_queue:count_acked());
	end);

	module:hook("archive-message-added", function (event)
		local ok, err = pcall(add, event.for_user, event.origin, event.stanza, event.id);
		if not ok then module:log("error", "Could not add a message of %s to the cache: %s", event.for_user, err); end
	end);

	-- A query for everything after a message that has been deleted by now (section 11.2)
	module:hook("iq-set/self/"..xmlns_mam..":query", function (event)
		local origin, stanza = event.origin, event.stanza;
		local device = origin.mls_device;
		if not device then return; end
		local query = stanza.tags[1];
		local set = query:get_child("set", "http://jabber.org/protocol/rsm");
		local after = set and set:get_child("after");
		local form = query:get_child("x", "jabber:x:data");
		local field;
		for f in form and form:childtags("field") or function () end do
			if f.attr.var == "with" then return; end -- not catching up
			if f.attr.var == "after-id" then field = f:get_child("value"); end
		end
		local element = after or field;
		local index = load_index(origin.username);
		local changed = prune(origin.username, index);
		if not element then
			if index.lost[device] then index.lost[device], changed = nil, true; end
			if changed then save_index(origin.username, index); end
			return;
		end
		if changed then save_index(origin.username, index); end
		local id = element:get_text();
		local known = index.items[id] or index.gone[id];
		if not known then return; end
		if (index.lost[device] or 0) > known.n then
			origin.send(st.error_reply(stanza, "modify", "item-not-found", "Messages that this device has not fetched were deleted"));
			return true;
		end
		if index.items[id] then return; end
		-- Start behind the last message before it that is still there
		local previous, n;
		for key, item in pairs(index.items) do
			if item.n < known.n and (not n or item.n > n) then previous, n = key, item.n; end
		end
		if previous then
			element[1] = previous;
		elseif after then
			set:maptags(function (tag) if tag ~= after then return tag; end end);
		else
			form:maptags(function (tag) if tag.attr.var ~= "after-id" then return tag; end end);
		end
	end, 2);

	-- Messages that the server of a space, or an admin, has removed count as neither missing nor waiting
	module:hook("mls-cache-removed", function (event)
		local index = load_index(event.username);
		local changed;
		for _, id in ipairs(event.ids) do
			local item = index.items[id];
			local log = item and item.log and index.logs[item.log];
			if log then log.unconfirmed[item.seq], changed = nil, true; end
		end
		if changed then save_index(event.username, index); end
	end);

	-- Messages for a single device (section 11.3)
	local function check_single(event)
		local origin, stanza = event.origin, event.stanza;
		local single = origin.type == "c2s" and stanza:get_child("single-device", xmlns_mls);
		if not single or stanza.attr.type == "error" then return; end
		if stanza.attr.to and stanza.attr.to ~= origin.username.."@"..origin.host then
			origin.send(st.error_reply(stanza, "modify", "bad-request", "Only for messages to yourself"));
			return true;
		end
		if not active_devices(origin.username)[single.attr.id or ""] then
			origin.send(st.error_reply(stanza, "cancel", "item-not-found", "No such device"));
			return true;
		end
	end
	-- Only servers say that something was delivered (section 7.2)
	local function check_forged(event)
		if event.origin.type == "c2s" and event.stanza.attr.type ~= "error" and event.stanza:get_child("delivered", xmlns_receipts) then
			event.origin.send(st.error_reply(event.stanza, "cancel", "not-allowed", "Only servers send receipts"));
			return true;
		end
	end
	for _, to in ipairs { "bare", "full", "host" } do
		module:hook("pre-message/"..to, check_forged, 3);
		module:hook("pre-message/"..to, check_single, 2);
	end
	module:hook("carbons-should-copy", function (event)
		if event.stanza:get_child("single-device", xmlns_mls) then
			event.reason = "single device";
			return false;
		end
	end, 2);

	-- mod_mam archives a message to oneself twice, when it is sent and when it
	-- arrives. Only the second copy is what devices are sent, so the first one
	-- would never be confirmed.
	local sending_to_self = false;
	for _, to in ipairs { "bare", "full" } do
		module:hook("pre-message/"..to, function (event)
			local origin, stanza = event.origin, event.stanza;
			local me = origin.type == "c2s" and origin.username.."@"..origin.host;
			sending_to_self = me and (not stanza.attr.to or jid_bare(stanza.attr.to) == me)
				and select(2, active_devices(origin.username)) or false;
		end, 0.5); -- around mod_mam
		module:hook("pre-message/"..to, function () sending_to_self = false; end, -0.5);
	end
	module:hook("archive-should-store", function ()
		if sending_to_self then return false; end
	end, 1);

	-- Before mod_mam
	module:hook("message/bare", function (event)
		local stanza = event.stanza;
		if stanza.attr.type == "error" then
			local sent = in_flight:get(stanza.attr.id or "");
			if not sent or stanza.attr.to ~= sent.username.."@"..host then return; end
			in_flight:set(stanza.attr.id, nil);
			if sent.address then report_refused(sent, stanza); else receipt_failed(sent, stanza); end
			return true;
		end
		if stanza:get_child("delivered", xmlns_receipts) and stanza.attr.from and jid_resource(stanza.attr.from) then
			return true;
		end
	end, 2);

	-- After mod_mam, before anything picks a single resource
	module:hook("message/bare", function (event)
		local stanza = event.stanza;
		local username = jid_split(stanza.attr.to or stanza.attr.from);
		local single = stanza:get_child("single-device", xmlns_mls);
		local receipt = (stanza.attr.type or "normal") == "normal" and stanza:get_child("delivered", xmlns_receipts);
		if not (single or receipt) or stanza.attr.type == "error" or not user_exists(username, host) then return; end
		local user = bare_sessions[username.."@"..host];
		for _, session in pairs(user and user.sessions or {}) do
			if session.full_jid and (not single or session.mls_device == single.attr.id) then session.send(stanza); end
		end
		return true;
	end, -0.3);

	-- Typing notifications are never stored, and nobody hears of those that can't be delivered
	local function drop_ephemeral(event)
		if event.stanza.name == "message" and event.stanza:get_child("no-store", xmlns_hints)
		and not event.stanza:get_child("delivered", xmlns_receipts) then
			return true;
		end
	end
	module:hook("message/offline/handle", drop_ephemeral, 2);
	module:hook("delivery/failure", drop_ephemeral, 2);

	-- No push notification for what the user is not notified of
	module:hook("cloud_notify/push", function (event)
		local stanza = event.original_stanza;
		if not stanza or stanza.name ~= "message" then return; end
		local entry = stanza:get_child("entry", xmlns_groups);
		local own = entry and entry.attr.actor == stanza.attr.to
			or not entry and stanza.attr.from and jid_bare(stanza.attr.from) == jid_bare(stanza.attr.to or "");
		if own or stanza:get_child("not-urgent", xmlns_mls) or stanza:get_child("no-store", xmlns_hints)
		or stanza:get_child("delivered", xmlns_receipts) or entry and stanza:get_child("only-for", xmlns_groups) then
			event.reason = "nothing to notify of";
			return true;
		end
	end, 5);

	module:add_timer(2, function ()
		for username in receipt_store:users() do
			for to in pairs(receipt_store:get(username) or {}) do schedule_receipts(username, to); end
		end
	end);

	module:hourly("Delete messages that the cache does not need any more", function ()
		local users = {};
		for username in index_store:users() do users[#users+1] = username; end
		for _, username in ipairs(users) do
			local index = load_index(username);
			if prune(username, index) then save_index(username, index); end
		end
	end);
end

function lib.remove_user(username)
	index_store:set(username, nil);
	receipt_store:set(username, nil);
end

return lib;
