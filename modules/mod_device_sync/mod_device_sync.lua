-- Encrypted Device Sync, section 6.6: deleting files at the upload service.
-- Everything else of that document is relayed and cached by mod_mls like any other chat.
--
-- Load it on the upload component, next to http_file_share:
--
--   Component "upload.example.org" "http_file_share"
--       modules_enabled = { "device_sync" }
--
-- Only the file is removed. The record of its slot stays until http_file_share prunes it,
-- so deleting files doesn't reset the uploader's daily quota.

local jid_bare = require "util.jid".bare;
local st = require "util.stanza";
local url = require "socket.url";
local dm = require "core.storagemanager".olddm;

local xmlns = "urn:xmpp:device-sync:0";

if module:get_option("http_file_share_base_url") then
	module:log("warn", "Files are stored by another server (http_file_share_base_url), so they can't be deleted from here");
	return;
end

module:add_feature(xmlns.."#delete-file");

local uploads = module:open_store("uploads", "archive");

-- The path of the file of a slot, as http_file_share names it
local function file_of(slot)
	return dm.getpath(slot, module.host, "http_file_share", "bin");
end

local function exists(path)
	local f = io.open(path);
	if f then f:close(); return true; end
	return false;
end

-- The address is <base>/<slot>/<filename>, but the filename may be missing
local function slot_of(address, uploader)
	local parsed = address and url.parse(address);
	local segments = parsed and parsed.path and url.parse_path(parsed.path);
	if not segments then return nil; end
	for i = #segments, math.max(1, #segments - 1), -1 do
		local slot = segments[i];
		if slot:find("^[%w_-]+$") then
			local record, _, owner = uploads:get(nil, slot);
			if record then
				return owner == uploader and slot or nil;
			end
		end
	end
end

module:hook("iq-set/host/"..xmlns..":delete-file", function (event)
	local origin, stanza = event.origin, event.stanza;
	local slot = slot_of(stanza.tags[1].attr.url, jid_bare(stanza.attr.from));
	local path = slot and file_of(slot);
	-- The same answer for a missing file and for somebody else's
	if not path or not exists(path) then
		origin.send(st.error_reply(stanza, "cancel", "item-not-found"));
		return true;
	end
	local ok, err = os.remove(path);
	if not ok then
		module:log("error", "Could not delete %s: %s", path, err);
		origin.send(st.error_reply(stanza, "wait", "internal-server-error"));
		return true;
	end
	origin.send(st.reply(stanza));
	return true;
end);
