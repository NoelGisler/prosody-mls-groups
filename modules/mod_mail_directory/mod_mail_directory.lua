-- Mail History (urn:xmpp:mail-history:0), key directory (section 7)
--
--   Component "keys.example.org" "mail_directory"
--
-- Remembers which certificates mail services have had, and when, also after a service
-- has disappeared. It knows servers only, no users and no topics.

local promise = require "util.promise";
local jid_split = require "util.jid".split;
local jid_prep = require "util.jid".prep;
local datetime = require "util.datetime";
local cache = require "util.cache";
local throttle = require "util.throttle";
local base64 = require "util.encodings".base64;
local now = os.time;

local host = module.host;
local mail = module:require "mod_mail_service/mail_common";
local xmlns_mail, mkerr, elem = mail.xmlns, mail.error, mail.el;

module:depends("disco");
module:add_identity("directory", "mail-keys", module:get_option_string("name", "Keys of mail services"));

local check_interval = module:get_option_number("mail_directory_check_days", 7) * 86400;
local max_certificates = 100; -- for one service, against a server that changes its key all the time

-- { certificates = { { data, fingerprint, first, last } }, checked }
local store = module:open_store("mail_directory");
local native = mail.load_native();
local key = mail.load_keys(native, module:open_store("mail_service_keys"))[1];

local function refresh(service)
	return mail.send_iq("get", host, service, elem("certificate")):next(function (event)
		if not mail.is_authenticated(event.origin, service) then
			return promise.reject(mkerr("auth", "not-authorized", nil, "The connection to the service has no valid certificate"));
		end
		local el = event.stanza:get_child("certificate", xmlns_mail);
		local raw = el and mail.decode(el:get_text());
		local fingerprint = raw and #raw < 16384 and native.fingerprint(raw);
		if not fingerprint then return promise.reject(mkerr("modify", "not-acceptable", nil, "The service has no usable certificate")); end
		local data = store:get(service) or { certificates = {} };
		local current = data.certificates[#data.certificates];
		if not current or current.fingerprint ~= fingerprint then
			-- One that is used again gets another period of its own
			if #data.certificates >= max_certificates then return promise.reject(mkerr("cancel", "policy-violation")); end
			current = { data = base64.encode(raw), fingerprint = fingerprint, first = now() };
			data.certificates[#data.certificates+1] = current;
			module:log("info", "New certificate of %s: %s", service, fingerprint);
		end
		current.last, data.checked = now(), now();
		local ok, err = store:set(service, data);
		if not ok then error("Could not store the certificate of "..service..": "..tostring(err)); end
	end);
end

local throttles = cache.new(10000);

module:hook("iq-set/host/"..mail.xmlns_history..":register-service", mail.handler(function (_, stanza)
	local service = stanza.attr.from;
	if jid_split(service) or jid_prep(service) ~= service or service:find("/", 1, true) then
		error(mkerr("auth", "forbidden", nil, "Only a mail service can register itself"));
	end
	local t = throttles:get(service);
	if not t then
		t = throttle.create(10, 3600);
		throttles:set(service, t);
	end
	if not t:poll(1) then error(mkerr("wait", "resource-constraint")); end
	return refresh(service):next(function () return true; end);
end));

module:hook("iq-get/host/"..mail.xmlns_history..":service-keys", mail.handler(function (el)
	local service = jid_prep(el.attr.service);
	if not service then error(mail.bad("Invalid 'service'")); end
	local document = mail.history_el("service-history", { service = service, stamp = datetime.datetime() });
	for _, certificate in ipairs((store:get(service) or { certificates = {} }).certificates) do
		document:tag("service-certificate", { first = datetime.datetime(certificate.first), last = datetime.datetime(certificate.last) })
			:text(certificate.data):up();
	end
	local raw = tostring(document);
	return mail.history_el("service-keys", { service = service, signature = base64.encode(assert(native.sign(key.secret, raw))) }):text(base64.encode(raw));
end));

-- So that the operator can publish the directory's own certificate
module:hook("iq-get/host/"..xmlns_mail..":certificate", mail.handler(function ()
	return elem("certificate"):text(base64.encode(key.certificate));
end));

module:daily("Check the certificates of mail services", function ()
	local services = {};
	for service in store:users() do services[#services+1] = service; end
	for _, service in ipairs(services) do
		local data = store:get(service);
		if data and now() - data.checked >= check_interval then
			refresh(service):catch(function (e)
				module:log("debug", "Could not check %s: %s", service, type(e) == "table" and e.condition or e);
			end);
		end
	end
end);
module:log("info", "The certificate of the key directory %s has the fingerprint %s", host, key.fingerprint);
