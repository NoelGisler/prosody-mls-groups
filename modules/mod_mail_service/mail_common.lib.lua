-- What the two modules for "Mail Topics" (urn:xmpp:mail-topics:1) have in common:
-- errors, entries and their records, and large data (section 8.7).
-- luacheck: globals module prosody

local st = require "util.stanza";
local promise = require "util.promise";
local jid_prep = require "util.jid".prep;
local jid_split = require "util.jid".split;
local datetime = require "util.datetime";
local parse_xml = require "util.xml".parse;
local base64 = require "util.encodings".base64;
local hashes = require "util.hashes";
local net = require "util.net";
local x509 = require "util.x509";
local new_id = require "util.id".medium;
local long_id = require "util.id".long;
local dm = require "util.datamanager";
local now = os.time;

local xmlns_mail = "urn:xmpp:mail-topics:1";
local xmlns_mls = "urn:xmpp:mls:0";
local lib = { xmlns = xmlns_mail };

-- Letters whose Base64 is larger than this go by HTTP
local inline_limit = module:get_option_number("mail_inline_limit", 65536);

-- Small things ---------------------------------------------------------------

function lib.int(n) return ("%d"):format(n); end
local int = lib.int;

function lib.bool(value)
	if value == "true" or value == "1" then return true; end
	if value == "false" or value == "0" then return false; end
end

-- The bytes of a Base64 text, or nil
local function decode(text)
	text = (text or ""):gsub("%s+", "");
	if text == "" or #text % 4 ~= 0 or not text:match("^[%w+/]+=?=?$") then return nil; end
	return base64.decode(text);
end
lib.decode = decode;

-- Base64url without padding, as in JSON Web Signatures
function lib.to_url(data) return (base64.encode(data):gsub("[+/=]", { ["+"] = "-", ["/"] = "_", ["="] = "" })); end
local function from_url(text)
	if not text:match("^[%w_-]+$") or #text % 4 == 1 then return nil; end
	return base64.decode((text:gsub("[-_]", { ["-"] = "+", ["_"] = "/" }))..("="):rep(-#text % 4));
end

-- The same in standard form, for comparing
function lib.canonical(text)
	local raw = decode(text);
	return raw and base64.encode(raw);
end

function lib.sha256(data) return base64.encode(hashes.sha256(data)); end
local sha256 = lib.sha256;

-- An ID or a hash
local function is_hash(text)
	return text ~= nil and #text == 44 and text:match("^[%w+/]+=$") ~= nil;
end
lib.is_hash = is_hash;

function lib.is_id(text) return text ~= nil and #text == 32 and text:match("^[0-9a-f]+$") ~= nil; end

function lib.is_side(text) return text:match("^[0-9a-f]+$") ~= nil and #text == 16; end

-- For names in storage and in addresses
local function to_hex(id)
	return (base64.decode(id):gsub(".", function (c) return ("%02x"):format(c:byte()); end));
end
lib.to_hex = to_hex;

-- A normalised address of an account
function lib.is_account(jid)
	local node, _, resource = jid_split(jid);
	return node ~= nil and resource == nil and jid_prep(jid) == jid;
end

-- Children that are ours. Those built here have none of their own.
local function each(el, name)
	local list = {};
	for _, child in ipairs(el.tags) do
		if (not name or child.name == name) and (child.attr.xmlns == nil or child.attr.xmlns == xmlns_mail) then list[#list+1] = child; end
	end
	return list;
end
lib.each = each;

function lib.child(el, name) return each(el, name)[1]; end
local child = lib.child;

-- Errors ---------------------------------------------------------------------

-- Handlers and promises fail with these tables. 'app' is an element of ours.
function lib.error(err_type, condition, app, text)
	return { type = err_type, condition = condition, app = app, text = text };
end
local mkerr = lib.error;

function lib.el(name, attr)
	attr = attr or {};
	attr.xmlns = xmlns_mail;
	return st.stanza(name, attr);
end

function lib.bad(text) return mkerr("modify", "bad-request", nil, text); end
function lib.unknown() return mkerr("cancel", "item-not-found"); end
local bad = lib.bad;

function lib.send_error(origin, stanza, e)
	if type(e) ~= "table" or not e.condition then
		module:log("error", "Unexpected error: %s", e);
		e = mkerr("wait", "internal-server-error");
	end
	local reply = st.error_reply(stanza, e.type, e.condition, type(e.text) == "string" and e.text or nil);
	if type(e.app) == "string" then -- from the Delivery Service
		local attr = { xmlns = xmlns_mls };
		for name, value in pairs(e.attr or {}) do attr[name] = value; end
		reply:tag(e.app, attr):up();
	elseif e.app then
		reply:add_child(e.app);
	end
	origin.send(reply);
	return true;
end

-- A handler returns the element for the result, true for an empty one, or a promise of these
function lib.handler(f)
	local function trace(e)
		return type(e) == "table" and e or debug.traceback(tostring(e), 2);
	end
	return function (event)
		local origin, stanza = event.origin, event.stanza;
		local function answer(result)
			local reply = st.reply(stanza);
			if result ~= true then reply:add_child(result); end
			origin.send(reply);
		end
		local ok, result = xpcall(f, trace, stanza.tags[1], stanza, origin);
		if not ok then return lib.send_error(origin, stanza, result); end
		if promise.is_promise(result) then
			result:next(answer):catch(function (e) lib.send_error(origin, stanza, e); end);
		else
			answer(result);
		end
		return true;
	end;
end

-- module:send_iq, but a reply from a local host that is an error also rejects
function lib.send_iq(iq_type, from, to, el, timeout)
	local iq = st.iq({ type = iq_type, from = from, to = to, id = new_id() }):add_child(el);
	return module:send_iq(iq, nil, timeout):next(function (event)
		local reply = event.stanza;
		if reply.attr.type ~= "error" then return event; end
		local err_type, condition, text = reply:get_error();
		return promise.reject(mkerr(err_type, condition, nil, text));
	end);
end

-- Whether what this session sends really comes from this domain: from this server,
-- or over TLS with a valid certificate for exactly this name. Server Dialback is not enough.
function lib.is_authenticated(origin, domain)
	if origin.type == "local" or origin.type == "component" then return prosody.hosts[domain] ~= nil; end
	if prosody.hosts[domain] or not (origin.type or ""):match("^s2s") then return false; end
	if not origin.secure or origin.cert_chain_status ~= "valid" then return false; end
	local conn = origin.conn;
	local cert;
	if conn.ssl_peercertificate then
		cert = conn:ssl_peercertificate();
	else
		local socket = conn.socket and conn:socket();
		cert = socket and socket.getpeercertificate and socket:getpeercertificate();
	end
	return cert ~= nil and x509.verify_identity(domain, "xmpp-server", cert) or false;
end

-- The waiting time before the next attempt, for something that has been tried this often
function lib.backoff(tries) return math.min(60 * 2 ^ (tries - 1), 6 * 3600); end

-- Records and entries ----------------------------------------------------------

-- Reads a signed record, which is a JSON Web Signature. Returns nil if it isn't one. The signature is
-- for the clients: a topic recognises its own records by their ID, and an own server takes what the topic sends.
local function parse_record(jws)
	local payload = jws:match("^[%w_-]+%.([%w_-]+)%.[%w_-]+$");
	local raw = payload and from_url(payload);
	if not raw then return nil; end
	local ok, doc = pcall(parse_xml, raw);
	if not ok or not doc or doc.name ~= "record" or doc.attr.xmlns ~= xmlns_mail then return nil; end
	local attr = doc.attr;
	local number, received = tonumber(attr.number), datetime.parse(attr.received or "");
	if attr.version ~= "1" or not attr.topic or not attr.part or not lib.is_side(attr.part) or not number or number < 1 or number % 1 ~= 0
		or not received or attr.previous and not is_hash(attr.previous) or attr.side and not lib.is_side(attr.side) then
		return nil;
	end
	local record = {
		topic = attr.topic, side = attr.side, part = attr.part, number = number, received = received;
		group = attr["group-id"], epoch = tonumber(attr.epoch);
		author = attr.author, previous = attr.previous, ended = lib.bool(attr.ended) or false;
		members = {}, changes = {}, files = {};
	};
	for _, el in ipairs(each(doc)) do
		if el.name == "member" then
			if not el.attr.jid then return nil; end
			record.members[#record.members+1] = { jid = el.attr.jid, since = el.attr.since };
			if lib.bool(el.attr.owner) then record.owner = el.attr.jid; end
		elseif el.name == "data" or el.name == "file" then
			local size = tonumber(el.attr.size);
			if not size or not is_hash(el.attr.sha256) then return nil; end
			local ref = { size = size, sha256 = el.attr.sha256 };
			if el.name == "data" then record.data = ref; else record.files[#record.files+1] = ref; end
		else
			record.changes[#record.changes+1] = { name = el.name, attr = el.attr };
		end
	end
	return record;
end

-- The change with this name that concerns this account, or any if 'jid' is nil
function lib.change_of(record, name, jid)
	for _, change in ipairs(record.changes) do
		if change.name == name and (not jid or change.attr.jid == jid) then return change; end
	end
end

function lib.has_member(record, jid)
	for _, member in ipairs(record.members) do
		if member.jid == jid then return true; end
	end
	return false;
end

-- A <data/> or <file/> element as { size, sha256, url } or { size, sha256, raw }
local function parse_data(el)
	if el.attr.url then
		local size = tonumber(el.attr.size);
		if not size or size < 1 or not is_hash(el.attr.sha256) then error(bad("Size or hash is missing")); end
		return { size = size, sha256 = el.attr.sha256, url = el.attr.url };
	end
	local raw = decode(el:get_text());
	if not raw then error(bad("Invalid Base64 in <"..el.name.."/>")); end
	return { size = #raw, sha256 = sha256(raw), raw = raw };
end
lib.parse_data = parse_data;

-- An encrypted object of MLS as { raw } or { size, sha256, url }
local function parse_mls(el, name)
	local object = el:get_child(name, xmlns_mls) or el:get_child(name);
	if not object then return nil; end
	local ref = parse_data(object);
	ref.element = name;
	return ref;
end

-- The <commit/>, <commit-file/> and <welcome/> elements in an entry, in their order:
-- { { name, epoch, proposals = { Base64 }, devices = { ID }, objects = { as from parse_data, with 'element' } } }
-- A <commit-file/> is passed on unread and has only 'name' and one object.
local function parse_changes_of_group(el)
	local list = {};
	for _, c in ipairs(el.tags) do
		if c.attr.xmlns == xmlns_mls and (c.name == "commit" or c.name == "welcome") then
			local epoch = tonumber(c.attr.epoch);
			if not epoch then error(bad("Epoch is missing")); end
			local item = { name = c.name, epoch = epoch, proposals = {}, devices = {}, objects = {} };
			for _, part in ipairs(c.tags) do
				if part.name == "proposal" then
					item.proposals[#item.proposals+1] = lib.canonical(part:get_text()) or error(bad("Invalid <proposal/>"));
				elseif part.name == "device" then
					item.devices[#item.devices+1] = part.attr.id;
				end
			end
			for _, name in ipairs(c.name == "commit" and { "handshake" } or { "welcome-message", "tree" }) do
				item.objects[#item.objects+1] = parse_mls(c, name) or error(bad("<"..name.."/> is missing"));
			end
			list[#list+1] = item;
		elseif c.attr.xmlns == el.attr.xmlns and c.name == "commit-file" then
			local ref = parse_data(c);
			if not ref.url then error(bad("The address of <commit-file/> is missing")); end
			ref.element = c.name;
			list[#list+1] = { name = c.name, objects = { ref } };
		end
	end
	return list;
end

-- Reads an <entry/>. What it contains agrees with its record, but it can lack something.
-- Returns { id, raw (the signed record), record, group, data, files, topic_key }
function lib.parse_entry(el)
	local record_el = child(el, "record");
	local raw = record_el and (record_el:get_text() or ""):gsub("%s+", "");
	local record = raw and #raw <= 1536 * 1024 and parse_record(raw);
	if not record then error(bad("Invalid record")); end
	local entry = { id = sha256(raw), raw = raw, record = record, files = {}, group = parse_changes_of_group(el), topic_key = child(el, "topic-key") };
	local data = child(el, "data");
	if data then
		entry.data = parse_data(data);
		if not record.data or entry.data.sha256 ~= record.data.sha256 or entry.data.size ~= record.data.size then
			error(bad("The letter doesn't agree with the record"));
		end
	end
	for i, file in ipairs(each(el, "file")) do
		local ref, expected = parse_data(file), record.files[i];
		if not expected or ref.sha256 ~= expected.sha256 or ref.size ~= expected.size then
			error(bad("The files don't agree with the record"));
		end
		entry.files[i] = ref;
	end
	return entry;
end

-- Whether an entry has everything that its record lists
function lib.is_complete(entry)
	return (not entry.record.data or entry.data ~= nil) and #entry.files == #entry.record.files;
end

-- Large data ---------------------------------------------------------------------
--
-- Files lie in the data directory under their hash, once for each host. The store says
-- who still needs them: { size, refs = { [owner] = { token, time } } }. An owner is one
-- entry of one topic or account, and has an address of its own for the file.

local blobs = module:open_store("mail_blobs");
local base_url;
-- [host] = { base, read } for all hosts of this server, which need no HTTP among themselves
local local_hosts = module:shared("/*/mail_blobs/hosts");

local function path_of(name, create) return dm.getpath(name, module.host, "mail_blobs", "bin", create); end

local function read_file(name)
	local f = io.open(path_of(name), "rb");
	if not f then return nil; end
	local data = f:read("*a");
	f:close();
	return data;
end

local function find_blob(path)
	local name, token = path:match("^(%x+)/([%w_-]+)$");
	local blob = name and #name == 64 and blobs:get(name);
	for _, ref in pairs(blob and blob.refs or {}) do
		if ref.token == token then return name, blob; end
	end
end

function lib.serve_blobs(path)
	module:depends("http");
	module:provides("http", {
		name = "mail";
		default_path = path;
		route = {
			["GET /*"] = function (event, rest)
				local name, blob = find_blob(rest);
				local f = name and io.open(path_of(name), "rb");
				if not f then return 404; end
				local headers = event.response.headers;
				headers.content_type = "application/octet-stream";
				headers.content_length = int(blob.size);
				headers.x_content_type_options = "nosniff";
				headers.access_control_allow_origin = "*"; -- the address is the secret, and clients can be web pages
				return event.response:send_file(f);
			end;
		};
	});
	base_url = module:http_url("mail", path):gsub("/*$", "/");
	if not base_url:match("^https://") then
		module:log("warn", "No HTTPS URL for this host, so large letters and files can't be handed out. Set http_external_url.");
	elseif base_url:match("^https://([^/:]+)") ~= module:get_option_string("http_host", module.host) then
		-- Prosody picks the host by name, so a URL inherited from the global section usually leads to the wrong one
		module:log("warn", "Files of %s are offered at %s. Unless a proxy maps that to this host, set http_external_url for this host.", module.host, base_url);
	end
	local_hosts[module.host] = {
		base = base_url;
		read = function (rest)
			local name = find_blob(rest);
			return name and read_file(name);
		end;
	};
	module:daily("Remove unused mail files", function ()
		-- What was fetched for a request that then failed, or during which the server stopped
		local names = {};
		for name in blobs:users() do names[#names+1] = name; end
		for _, name in ipairs(names) do
			local blob = blobs:get(name);
			for owner, ref in pairs(blob and blob.refs or {}) do
				if owner:sub(1, 4) == "new/" and ref.time < now() - 86400 then lib.release(name, owner); end
			end
		end
	end);
end

function module.unload() local_hosts[module.host] = nil; end

-- Stores data for an owner and returns the name
local function put(raw, owner)
	local name = to_hex(sha256(raw));
	local blob = blobs:get(name);
	if not blob then
		local path = path_of(name, true);
		local f, err = io.open(path..".new", "wb");
		local ok = f and f:write(raw);
		if f then ok = f:close() and ok; end
		ok = ok and os.rename(path..".new", path);
		if not ok then error("Could not write "..path..": "..tostring(err)); end
		blob = { size = #raw, refs = {} };
	end
	blob.refs[owner] = blob.refs[owner] or { token = long_id(), time = now() };
	local ok, err = blobs:set(name, blob);
	if not ok then error("Could not store a file: "..tostring(err)); end
	return name;
end

function lib.release(name, owner)
	local blob = blobs:get(name);
	if not blob then return; end
	blob.refs[owner] = nil;
	if next(blob.refs) then
		blobs:set(name, blob);
	else
		blobs:set(name, nil);
		os.remove(path_of(name));
	end
end

-- Hands a file that was fetched for a request over to its entry
local function hand_over(name, from, to)
	local blob = blobs:get(name);
	if not blob then error("A file has disappeared: "..name); end
	blob.refs[to] = blob.refs[to] or { token = long_id(), time = now() };
	blob.refs[from] = nil;
	local ok, err = blobs:set(name, blob);
	if not ok then error("Could not store a file: "..tostring(err)); end
end

-- Networks that no address given by a user may lead into
local function is_public(ip)
	local b = net.pton(ip);
	if not b then return false; end
	local x, y, z = b:byte(1, 3);
	if #b == 4 then
		return not (x == 0 or x == 10 or x == 127 or x >= 224 or x == 100 and y >= 64 and y <= 127 or x == 169 and y == 254
			or x == 172 and y >= 16 and y <= 31 or x == 192 and (y == 168 or y == 0 and (z == 0 or z == 2)) or x == 198 and (y == 18 or y == 19 or y == 51 and z == 100)
			or x == 203 and y == 0 and z == 113);
	end
	-- Of IPv6, only global unicast without the ranges that contain other addresses or are special
	return x >= 0x20 and x <= 0x3f and not (x == 0x20 and (y == 0x02 or y == 0x01 and (z < 2 or z == 0x0d)));
end
lib.is_public = is_public;

local trusted_hosts = module:get_option_set("mail_trusted_upload_hosts", {});
local fetch_timeout = module:get_option_number("mail_fetch_timeout", 120);

-- Promise of the data at an https address. net.http can't be told which addresses to avoid,
-- so this connects by itself. It doesn't follow redirects.
local function download(url, max)
	local connect = require "net.connect".connect;
	local resolver = require "net.resolvers.basic";
	local parser_new = require "net.http.parser".new;
	local add_task = require "util.timer".add_task;
	local parsed = require "socket.url".parse(url);
	local function failed(text) return promise.reject(mkerr("wait", "remote-server-timeout", nil, text)); end
	if not parsed or parsed.scheme ~= "https" or not parsed.host or parsed.userinfo or url:match("[%c%s]") then
		return promise.reject(mkerr("modify", "not-acceptable", nil, "Only https addresses are accepted"));
	end
	local name = parsed.host;
	local port = tonumber(parsed.port or 443);
	if not port then return failed("Invalid address"); end
	return promise.new(function (resolve, reject)
		local conn, finished;
		local function finish(err, body)
			if finished then return; end
			finished = true;
			if conn then conn:close(); end
			if err then
				module:log("debug", "Could not fetch a file from %s: %s", name, err);
				failed("The file could not be fetched"):catch(reject);
			else
				resolve(body);
			end
		end
		local limits = { body_size_limit = max, buffer_size_limit = max + 65536 };
		local parser = parser_new(function (response)
			if response.partial then
				if response.body_length and response.body_length > max then finish("too large"); end
				return;
			end
			if response.code ~= 200 then return finish("status "..tostring(response.code)); end
			finish(nil, response.body);
		end, finish, "client", function () return limits; end);
		local listener = {};
		function listener.onconnect(c)
			conn = c;
			if finished then return c:close(); end
			local socket = c:socket();
			if not (c:ssl() and socket.getpeerverification and socket:getpeerverification()) then return finish("no valid certificate"); end
			local cert = socket:getpeercertificate();
			if not cert or not x509.verify_identity(name, false, cert) then return finish("certificate for another name"); end
			local path = (parsed.path or "/")..(parsed.query and "?"..parsed.query or "");
			c:write("GET "..path.." HTTP/1.1\r\nHost: "..name..(port ~= 443 and ":"..int(port) or "").."\r\nUser-Agent: Prosody XMPP Server\r\nConnection: close\r\n\r\n");
		end
		function listener.onincoming(_, data)
			if not finished then parser:feed(data); end
		end
		function listener.ondisconnect(_, err)
			if not finished then parser:feed(nil); end
			finish(err or "closed");
		end
		function listener.onfail(_, err) finish(err or "no connection"); end

		local names = resolver.new(name, port, "tcp", { servername = name });
		local checked = {
			hostname = name;
			next = function (self, callback)
				names:next(function (conn_type, ip, ...)
					if conn_type and not is_public(ip) and not trusted_hosts:contains(name) then
						module:log("warn", "Not fetching a file from %s, because %s is a private address. See mail_trusted_upload_hosts.", name, ip);
						return self:next(callback);
					end
					self.last_error = names.last_error;
					return callback(conn_type, ip, ...);
				end);
			end;
		};
		connect(checked, listener, { sslctx = require "net.http".default.options.sslctx });
		add_task(fetch_timeout, function () finish("timeout"); end);
	end);
end

local function fetch(ref)
	for _, server in pairs(local_hosts) do
		if ref.url:sub(1, #server.base) == server.base then
			local raw = server.read(ref.url:sub(#server.base + 1));
			if raw then return promise.resolve(raw); end
		end
	end
	return download(ref.url, ref.size);
end

-- Puts data that is at hand to what was collected for an entry. Returns { size, sha256, text or name }
function lib.hold(held, raw)
	local ref, text = { size = #raw, sha256 = sha256(raw) }, base64.encode(raw);
	if #text <= inline_limit then
		ref.text = text;
	else
		ref.name = put(raw, held.owner);
		held.names[#held.names+1] = ref.name;
	end
	return ref;
end

-- The same for something that is always a file
local function hold_file(held, raw)
	local ref = { size = #raw, sha256 = sha256(raw), name = put(raw, held.owner) };
	held.names[#held.names+1] = ref.name;
	return ref;
end

-- A commit for an entry. If it is large, or the entry contains much already, the whole element becomes a file.
function lib.hold_commit(held, epoch, proposals, handshake)
	local el = st.stanza("commit", { xmlns = xmlns_mls, epoch = int(epoch) });
	for _, proposal in ipairs(proposals) do el:text_tag("proposal", proposal); end
	el:text_tag("handshake", base64.encode(handshake));
	local text = tostring(el);
	held.commits = (held.commits or 0) + #text;
	if held.commits > inline_limit then
		held.commits = held.commits - #text;
		local ref = hold_file(held, text);
		ref.element = "commit-file";
		return { name = "commit-file", objects = { ref } };
	end
	local object = lib.hold(held, handshake);
	object.element = "handshake";
	return { name = "commit", epoch = epoch, proposals = proposals, objects = { object } };
end

function lib.new_held() return { owner = "new/"..new_id(), files = {}, names = {} }; end

-- Gets the letter and the files of an entry ('data', 'files') and the changes of its MLS group, if there
-- are any, one after the other. Promise of a table to pass to lib.keep or lib.drop
function lib.collect(data, files, max_letter, max_file, group)
	local held = lib.new_held();
	local function too_large() return promise.reject(mkerr("modify", "policy-violation", nil, "Too large")); end
	local function get(ref, max)
		if ref.size > max then return too_large(); end
		local source = ref.raw and promise.resolve(ref.raw) or fetch(ref);
		return source:next(function (raw)
			if #raw ~= ref.size or sha256(raw) ~= ref.sha256 then
				error(mkerr("modify", "not-acceptable", nil, "Size or hash is wrong"));
			end
			return raw;
		end);
	end
	local work = promise.resolve();
	if data then
		work = work:next(function () return get(data, max_letter); end):next(function (raw)
			held.data = lib.hold(held, raw);
		end);
	end
	for i, file in ipairs(files) do
		work = work:next(function () return get(file, max_file); end):next(function (raw)
			held.files[i] = hold_file(held, raw);
		end);
	end
	for i, change in ipairs(group or {}) do
		held.group = held.group or {};
		held.group[i] = { name = change.name, epoch = change.epoch, proposals = change.proposals, devices = change.devices, objects = {} };
		for n, object in ipairs(change.objects) do
			work = work:next(function () return get(object, max_letter); end):next(function (raw)
				held.group[i].objects[n] = (change.name == "commit-file" and hold_file or lib.hold)(held, raw);
				held.group[i].objects[n].element = object.element;
			end);
		end
	end
	return work:next(function () return held; end, function (e)
		lib.drop(held);
		return promise.reject(e);
	end);
end

function lib.drop(held)
	for _, name in ipairs(held.names) do lib.release(name, held.owner); end
end

function lib.keep(held, owner)
	local done = {};
	for _, name in ipairs(held.names) do
		if not done[name] then hand_over(name, held.owner, owner); end
		done[name] = true;
	end
end

-- 'item' is what is stored for an entry: { record, data, files, group }
function lib.release_all(item, owner)
	if item.data and item.data.name then lib.release(item.data.name, owner); end
	for _, file in ipairs(item.files or {}) do lib.release(file.name, owner); end
	for _, change in ipairs(item.group or {}) do
		for _, object in ipairs(change.objects) do
			if object.name then lib.release(object.name, owner); end
		end
	end
end

local function reference(name, ref, owner)
	local blob = blobs:get(ref.name);
	local mine = blob and blob.refs[owner];
	if not mine then
		module:log("error", "A file of %s is missing", owner);
		return nil;
	end
	return st.stanza(name, { size = int(ref.size), sha256 = ref.sha256, url = base_url..ref.name.."/"..mine.token });
end

local function blob_element(name, ref, owner)
	return ref.text and st.stanza(name):text(ref.text) or reference(name, ref, owner);
end

-- Whether everything is there that is needed to hand out this entry
function lib.has_all(item, owner)
	local function there(ref)
		local blob = ref.name and blobs:get(ref.name);
		return ref.text ~= nil or blob ~= nil and blob.refs[owner] ~= nil;
	end
	if item.data and not there(item.data) then return false; end
	for _, file in ipairs(item.files or {}) do
		if not there(file) then return false; end
	end
	return true;
end

-- The <entry/> for what is stored. 'what' is "record" (only this), "letter" (without what has happened to
-- the MLS group), or an account that gets everything that is meant for it.
function lib.entry_element(item, owner, what)
	local el = st.stanza("entry"):text_tag("record", item.record);
	if what == "record" then return el; end
	for _, change in ipairs(what ~= "letter" and item.group or {}) do
		if change.name == "commit-file" then
			local ref = reference(change.name, change.objects[1], owner);
			if ref then el:add_child(ref); end
		elseif not change.account or change.account == what then
			el:tag(change.name, { xmlns = xmlns_mls, epoch = int(change.epoch) });
			for _, device in ipairs(change.devices or {}) do el:tag("device", { id = device }):up(); end
			for _, proposal in ipairs(change.proposals or {}) do el:text_tag("proposal", proposal); end
			for _, object in ipairs(change.objects) do
				local child_el = blob_element(object.element, object, owner);
				if child_el then el:add_child(child_el); end
			end
			el:up();
		end
	end
	local data = item.data and blob_element("data", item.data, owner);
	if data then el:add_child(data); end
	for _, file in ipairs(item.files or {}) do
		local ref = reference("file", file, owner);
		if ref then el:add_child(ref); end
	end
	return el;
end

-- Roughly the number of bytes that an element from entry_element takes in a stanza
function lib.weight(item)
	local weight = #item.record + (item.data and item.data.text and #item.data.text or 0) + 1000;
	for _, change in ipairs(item.group or {}) do
		for _, object in ipairs(change.objects) do weight = weight + (object.text and #object.text or 0); end
		for _, proposal in ipairs(change.proposals or {}) do weight = weight + #proposal; end
	end
	return weight;
end

return lib;
