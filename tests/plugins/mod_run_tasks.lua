-- For tests only: runs all periodic tasks of the host at once
local st = require "util.stanza";
module:hook("iq-set/host/urn:test:tasks:run", function (event)
	for _, task in ipairs(module:get_host_items("task")) do
		if task.name:find("MLS") or task.name:find("group") or task.name:find("space") then
			module:log("info", "Running %s", task.name);
			task:run(os.time());
		end
	end
	event.origin.send(st.reply(event.stanza));
	return true;
end);

-- Sends a request as an account server or Delivery Service would, and returns the reply
module:hook("iq-set/host/urn:test:tasks:send", function (event)
	local el = event.stanza.tags[1];
	local child = st.clone(el.tags[1]);
	module:send_iq(st.iq({ type = "set", from = el.attr.from, to = el.attr.to, id = "test" }):add_child(child)):next(function (reply)
		event.origin.send(st.reply(event.stanza):add_child(reply.stanza.tags[1]));
	end, function ()
		event.origin.send(st.error_reply(event.stanza, "cancel", "undefined-condition"));
	end);
	return true;
end);
