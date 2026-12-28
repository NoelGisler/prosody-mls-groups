-- For tests only: runs the periodic tasks of the mail modules at once, and says what is stored
local st = require "util.stanza";
module:hook("iq-set/host/urn:test:mail:run", function (event)
	for _, task in ipairs(module:get_host_items("task")) do
		if task.name:lower():find("mail") then
			module:log("info", "Running %s", task.name);
			task:run(os.time());
		end
	end
	event.origin.send(st.reply(event.stanza));
	return true;
end);

-- Sends a request in the name of this server, and returns the reply
module:hook("iq-set/host/urn:test:mail:send", function (event)
	local el = event.stanza.tags[1];
	module:send_iq(st.iq({ type = el.attr.type or "set", from = el.attr.from or module.host, to = el.attr.to, id = "test" }):add_child(st.clone(el.tags[1]))):next(function (reply)
		event.origin.send(st.reply(event.stanza):add_child(reply.stanza.tags[1]));
	end, function (e)
		event.origin.send(st.error_reply(event.stanza, "cancel", e.condition or "undefined-condition"));
	end);
	return true;
end);

module:hook("iq-set/host/urn:test:mail:delete", function (event)
	assert(require "core.usermanager".delete_user(event.stanza.tags[1].attr.username, module.host));
	event.origin.send(st.reply(event.stanza));
	return true;
end);

-- Loses the stored record and letter of an entry
module:hook("iq-set/host/urn:test:mail:lose", function (event)
	assert(module:context(module.host):open_store("mail1_entries"):set(event.stanza.tags[1].attr.entry, nil));
	event.origin.send(st.reply(event.stanza));
	return true;
end);
