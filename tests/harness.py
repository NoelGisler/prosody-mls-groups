"""Starts two federated Prosody servers and provides XMPP clients with MLS.

a.test (127.0.0.1) hosts groups.a.test, b.test is on 127.0.0.2. Both names have
to be in /etc/hosts. See README.md.
"""
import asyncio, base64, hashlib, hmac, json, os, secrets, sqlite3, subprocess, urllib.error, urllib.request, uuid
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
G, M = "urn:xmpp:groups:1", "urn:xmpp:mls:0"
MAM, RSM, SID, HINTS = "urn:xmpp:mam:2", "http://jabber.org/protocol/rsm", "urn:xmpp:sid:0", "urn:xmpp:hints"
SE = "urn:ietf:params:xml:ns:xmpp-stanzas"
C, GC = "urn:xmpp:calls:0", "urn:xmpp:group-calls:2"
SR, SM = "urn:xmpp:server-receipts:0", "urn:xmpp:sm:3"
RC = "urn:xmpp:recovery-code:0"
LIVEKIT_SECRET = "a-secret-for-tests-with-32-characters"
IPS = {"a.test": "127.0.0.1", "b.test": "127.0.0.2"}
b64 = lambda b: base64.b64encode(b).decode()


class Server:
    def __init__(self, host, root, users, storage, prosody, native, extra="", shared_http=False, push=False):
        self.host, self.dir, self.prosody = host, os.path.join(root, host), prosody
        os.makedirs(self.dir + "/data")
        os.makedirs(self.dir + "/certs")
        accounts = f"{self.dir}/data/{host.replace('.', '%2e')}/accounts"
        os.makedirs(accounts)
        for u in users:
            open(f"{accounts}/{u.replace('-', '%2d')}.dat", "w").write('return { ["password"] = "x" };')
        component = 'Component "groups.a.test" "group_service"\n  modules_enabled = { "run_tasks", "group_calls" }\n  http_external_url = "https://groups.a.test/"\n' if host == "a.test" else ""
        if host == "a.test":
            component += 'Component "upload.a.test" "http_file_share"\n  modules_enabled = { "device_sync" }\n  http_external_url = "http://upload.a.test/"\n'
        open(self.dir + "/hosts", "w").write("127.0.0.1 a.test groups.a.test upload.a.test\n127.0.0.2 b.test\n")
        if shared_http:
            extra += f'\nhttp_host = "{host}"'
            component = component.replace('  http_external_url = "https://groups.a.test/"\n', "")
        # b.test has no media server, so the calls between the two are always hosted by a.test
        livekit_options = f'''
calls_livekit_url = "ws://127.0.0.1:7880"
calls_livekit_api_url = "http://127.0.0.1:7980"
calls_livekit_key = "testkey"
calls_livekit_secret = "{LIVEKIT_SECRET}"
calls_stun_host = "turn.a.test"''' if host == "a.test" else ""
        open(self.dir + "/prosody.cfg.lua", "w").write(f'''
run_as_root = true
pidfile = "{self.dir}/prosody.pid"
data_path = "{self.dir}/data"
plugin_paths = {{ "{HERE}/../modules", "{HERE}/plugins" }}
mls_native_library = "{native}"
interfaces = {{ "{IPS[host]}" }}
local_interfaces = {{ "{IPS[host]}" }}
http_ports = {{ 5280 }} https_ports = {{ }}
log = {{ debug = "{self.dir}/debug.log", warn = "{self.dir}/warn.log" }}
modules_enabled = {{ "roster", "saslauth", "dialback", "disco", "presence", "message", "iq", "carbons", "mam", "blocklist", "smacks", "admin_shell" }}
c2s_require_encryption = false  s2s_require_encryption = false  s2s_secure_auth = false
allow_unencrypted_plain_auth = true  authentication = "internal_plain"
storage = {{ accounts = "internal", roster = "internal" }}
default_storage = "{storage}"
sql = {{ driver = "SQLite3", database = "prosody.sqlite" }}
unbound = {{ hoststxt = "{self.dir}/hosts" }}
http_external_url = "https://{host}/"
mls_external_commits_per_hour = 6
group_service_position_interval = 1
account_groups_startup_check = 1
mls_dormant_days = 0.00004 -- 3.5 seconds
archive_expires_after = "30d"
mls_report_interval = 1
contact_permissions_offline_delay = 2
mls_cache_stranger_messages = 10
account_groups_stored_delay = 1
account_groups_stored_interval = 2
group_service_invite_days = 0.0001 -- 8.6 seconds
{livekit_options}
group_calls_lease = 4
calls_lease = 4
calls_ring_time = 6
group_calls_max_participants = 3
{extra}
VirtualHost "{host}"
  modules_enabled = {{ "mls", "account_groups", "calls", "recovery_code", "contact_permissions", "profiles", {'"cloud_notify",' if push else ""} "run_tasks" }}
{component}''')

    def start(self):
        self.proc = subprocess.Popen([*self.prosody, "--config", self.dir + "/prosody.cfg.lua", "-F"],
                                     stdout=open(self.dir + "/out.log", "a"), stderr=subprocess.STDOUT)

    def stop(self):
        self.proc.terminate()
        self.proc.wait(10)

    def drop_last_entries(self, keys):
        """Deletes the last entry of each log, while the server is stopped. Only for SQLite."""
        path = f"{self.dir}/data/prosody.sqlite"
        if not os.path.exists(path):
            return False
        with sqlite3.connect(path) as db:
            for key in keys:
                n = db.execute("DELETE FROM prosodyarchive WHERE sort_id = (SELECT max(sort_id) FROM prosodyarchive WHERE store = 'space_log' AND user = ?)", (key,)).rowcount
                assert n == 1, key
        db.close()
        return True

    def problems(self):
        text = open(self.dir + "/debug.log").read().splitlines()
        return [l for l in text if "\terror\t" in l or "raceback" in l]


class LiveKit:
    """Records what Prosody asks LiveKit to do, and passes it on to a real server if there is one"""

    def __init__(self, root, binary):
        self.root, self.binary, self.requests, self.process = root, binary, [], None

    async def start(self):
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 7980)
        if self.binary:
            config = self.root + "/livekit.yaml"
            open(config, "w").write(f"""
port: 7880
bind_addresses: ["127.0.0.1"]
rtc: {{ tcp_port: 7881, udp_port: 7882, use_external_ip: false, node_ip: 127.0.0.1, enable_loopback_candidate: true }}
keys: {{ testkey: "{LIVEKIT_SECRET}" }}
token_revocation: {{ enabled: true }}
""")
            self.process = subprocess.Popen([self.binary, "--config", config], stdout=open(self.root + "/livekit.log", "w"), stderr=subprocess.STDOUT)

    def stop(self):
        self.server.close()
        if self.process:
            self.process.terminate()
            self.process.wait(10)

    async def serve(self, r, w):
        head = (await r.readuntil(b"\r\n\r\n")).decode()
        headers = {k.lower(): v for k, v in (l.split(": ", 1) for l in head.split("\r\n")[1:] if l)}
        body = await r.readexactly(int(headers["content-length"]))
        path = head.split(" ")[1]
        claims = token_claims(headers["authorization"].split(" ")[1])
        code, answer = 200, b"{}"
        if self.process:
            def forward():
                q = urllib.request.Request("http://127.0.0.1:7880" + path, body, {"Content-Type": "application/json", "Authorization": headers["authorization"]})
                try:
                    with urllib.request.urlopen(q) as a:
                        return a.status, a.read()
                except urllib.error.HTTPError as e:
                    return e.code, e.read()
            code, answer = await asyncio.to_thread(forward)
        self.requests.append((path.rsplit("/", 1)[1], json.loads(body), claims, code))
        w.write(f"HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {len(answer)}\r\nConnection: close\r\n\r\n".encode() + answer)
        w.close()

    async def asked(self, method, **fields):
        for _ in range(80):
            for q in self.requests:
                if q[0] == method and all(q[1].get(k) == v for k, v in fields.items()):
                    return q
            await asyncio.sleep(0.1)
        raise AssertionError(f"LiveKit was not asked for {method} {fields}: {self.requests}")


def token_claims(token):
    """Checks the signature and returns the claims"""
    head, claims, sig = token.split(".")
    pad = lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    assert hmac.compare_digest(hmac.digest(LIVEKIT_SECRET.encode(), f"{head}.{claims}".encode(), "sha256"), pad(sig)), "signature"
    return json.loads(pad(claims))


livekit = None  # set by run.py

# What the test clients know about channels. A plain group chat is named by its space.
main_channel = {}  # space: address of its first open channel
private_channels = set()  # addresses


def channel_of(conv):
    """The address that messages are sent to"""
    return main_channel[conv] if conv in main_channel else conv


def mls_group_of(address):
    """The address of the MLS group and of the log that a channel uses"""
    return address if address in private_channels else address.split("/")[0]


class Error(Exception):
    def __init__(self, el):
        err = el.find("{*}error")
        self.type = err.get("type")
        names = [c.tag.split("}")[1] for c in err if not c.tag.endswith("}text")]
        self.condition, self.app = names[0], names[1] if len(names) > 1 else None
        text = err.find("{*}text")
        self.element = err
        self.app_el = next((c for c in err if c.tag.startswith("{" + M)), None)
        super().__init__(f"{self.condition}/{self.app}: {text.text if text is not None else ''}")


class Client:
    """A plain XMPP connection"""

    def __init__(self, jid, resource):
        self.bare, self.resource = jid, resource
        self.user, self.host = jid.split("@")
        self.full = f"{jid}/{resource}"
        self.pending, self.inbox, self.on_message, self.arrived = {}, [], [], asyncio.Event()
        self.sm, self.handled, self.token = asyncio.Event(), 0, None

    async def connect(self, presence=True):
        for _ in range(100):
            try:
                self.r, self.w = await asyncio.open_connection(IPS[self.host], 5222)
                break
            except OSError:
                await asyncio.sleep(0.1)
        await self.open()
        self.w.write(f"<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>{b64(f'{chr(0)}{self.user}{chr(0)}x'.encode())}</auth>".encode())
        assert (await self.next()).tag.endswith("success"), "login failed"
        await self.open()
        self.task = asyncio.create_task(self.loop())
        await self.iq("set", f"<bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>{self.resource}</resource></bind>")
        if presence:
            self.w.write(b"<presence/>")
        return self

    async def manage(self):
        """Turns on stream management. Nothing is acknowledged before ack() is called."""
        self.w.write(f"<enable xmlns='{SM}' resume='true'/>".encode())
        await asyncio.wait_for(self.sm.wait(), 10)
        return self

    async def ack(self):
        """Confirms everything that has arrived"""
        await asyncio.sleep(0.5)
        self.w.write(f"<a xmlns='{SM}' h='{self.handled}'/>".encode())
        await asyncio.sleep(0.5)

    async def open(self):
        self.parser, self.depth, self.ready = ET.XMLPullParser(["start", "end"]), 0, []
        self.w.write(f"<?xml version='1.0'?><stream:stream to='{self.host}' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>".encode())
        await self.next()  # features

    async def next(self):
        while not self.ready:
            data = await self.r.read(65536)
            if not data:
                raise ConnectionError("closed")
            self.parser.feed(data)
            for ev, el in self.parser.read_events():
                self.depth += 1 if ev == "start" else -1
                if ev == "end" and self.depth == 1:
                    self.ready.append(el)
        return self.ready.pop(0)

    async def loop(self):
        try:
            while True:
                el = await self.next()
                kind = el.tag.split("}")[1]
                if el.tag.startswith("{" + SM):
                    if kind in ("enabled", "resumed"):
                        self.handled, self.token = 0 if kind == "enabled" else self.handled, el.get("id") or self.token
                        self.sm.set()
                    continue
                if self.sm.is_set() and kind in ("iq", "message", "presence"):
                    self.handled += 1
                if kind == "iq" and el.get("type") in ("result", "error"):
                    f, then = self.pending.pop(el.get("id"), (None, None))
                    if then and el.get("type") == "result":
                        then(el)
                    if f and not f.done():
                        f.set_result(el)
                elif kind == "message":
                    for h in self.on_message:
                        h(el)
                    self.inbox.append(el)
                    self.arrived.set()
                elif kind == "iq":
                    self.inbox.append(el)
                    self.arrived.set()
        except (ConnectionError, asyncio.CancelledError):
            pass

    async def close(self):
        self.w.write(b"</stream:stream>")
        self.w.close()
        self.task.cancel()
        await asyncio.sleep(0.1)

    async def iq(self, type_, xml, to=None, then=None):
        """'then' is called with the reply on success, before anything that arrives after the reply is handled"""
        id_ = uuid.uuid4().hex
        f = asyncio.get_running_loop().create_future()
        self.pending[id_] = f, then
        self.w.write(f"<iq type='{type_}' id='{id_}'{f' to={chr(39)}{to}{chr(39)}' if to else ''}>{xml}</iq>".encode())
        el = await asyncio.wait_for(f, 40)
        if el.get("type") == "error":
            raise Error(el)
        return el

    async def fails(self, condition, type_, xml, to=None, app=None):
        try:
            await self.iq(type_, xml, to)
        except Error as e:
            assert (e.condition, e.app) == (condition, app), f"expected {condition}/{app}, got {e}"
            return e
        raise AssertionError(f"expected {condition}, but it worked: {xml[:200]}")

    async def wait(self, test, what="message", timeout=15):
        """The first message in the inbox for which test(el) holds; it is taken out"""
        async def search():
            while True:
                for m in self.inbox:
                    if test(m):
                        self.inbox.remove(m)
                        return m
                self.arrived.clear()
                await self.arrived.wait()
        try:
            return await asyncio.wait_for(search(), timeout)
        except asyncio.TimeoutError:
            raise AssertionError(f"{self.full}: no {what}; inbox: {[ET.tostring(m).decode()[:300] for m in self.inbox[-6:]]}") from None

    async def pages(self, extra, rsm):
        """The ids of the messages on one page of the user's archive, and the reply"""
        res = await self.archive(extra, rsm=rsm)
        return [m.get("id") for m in res], self.fin

    async def archive(self, extra="", to=None, rsm="<max>250</max>"):
        q = uuid.uuid4().hex
        first = len(self.inbox)
        fin = await self.iq("set", f"<query xmlns='{MAM}' queryid='{q}'><x xmlns='jabber:x:data' type='submit'><field var='FORM_TYPE' type='hidden'><value>{MAM}</value></field>"
                            f"{extra or '<field var=%sinclude-groupchat%s><value>true</value></field>' % (chr(39), chr(39))}</x><set xmlns='{RSM}'>{rsm}</set></query>", to)
        res = [m for m in self.inbox if (r := m.find(f"{{{MAM}}}result")) is not None and r.get("queryid") == q]
        for m in res:
            self.inbox.remove(m)
        self.fin = fin
        return [m.find(".//{jabber:client}message") for m in res]


def blob(parent, name):
    """The Base64 text of an element, fetched from the server if it is a reference"""
    el = parent.find("{*}" + name)
    url = el.get("url")
    if not url:
        return el.text
    host, path = url.removeprefix("https://").split("/", 1)
    ip = IPS[host.removeprefix("groups.")]
    data = urllib.request.urlopen(urllib.request.Request(f"http://{ip}:5280/{path}", headers={"Host": host})).read()
    assert len(data) == int(el.get("size")) and b64(hashlib.sha256(data).digest()) == el.get("sha256")
    Device.fetched += 1
    return b64(data)


class Mls:
    """The process with the MLS state of all test devices"""
    def __init__(self, path):
        self.p = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def __call__(self, op, **args):
        self.p.stdin.write(json.dumps({"op": op, **args}) + "\n")
        self.p.stdin.flush()
        r = json.loads(self.p.stdout.readline())
        if "error" in r:
            raise RuntimeError(f"{op}: {r['error']}")
        return r


mls = None  # set by run.py


class Device(Client):
    """A client that takes part in MLS conversations and handles what it is sent"""

    def __init__(self, jid, resource):
        super().__init__(jid, resource)
        self.name = self.full
        self.id = secrets.token_hex(16)
        self.on_message.append(self.handle)
        self.plain, self.sent, self.problems, self.reset_seen = {}, {}, [], set()
        self.accepting, self.follow_up = True, []

    def m(self, op, **a):
        return mls(op, name=self.name, **a)

    async def setup(self, first=True, identity=None, packages=5):
        await self.connect()
        self.identity = identity or self.bare
        self.key = self.m("device", account=self.bare)["key"]
        await self.iq("get", f"<devices xmlns='{M}'/>")
        await self.iq("get", f"<spaces xmlns='{G}'/>")
        if first:
            self.pub = mls("identity", name=self.identity)["public"]
            Device.identities[self.identity] = self.pub
        self.pub = Device.identities[self.identity]
        self.cert = self.m("certify", identity=self.identity, account=self.bare, device=self.id)["certificate"]
        r = await self.iq("set", self.registration())
        assert r[0].get("status") == "active"
        if packages:
            await self.publish(packages)
        return self

    identities, fetched = {}, 0

    def registration(self, element="register"):
        return f"<{element} xmlns='{M}' device='{self.id}' name='{self.resource}' identity-key='{self.pub}'><certificate>{self.cert}</certificate></{element}>"

    async def publish(self, n, attr=""):
        l = self.m("key_packages", n=n + 1)["list"]
        self.last_resort = l[0]
        r = await self.iq("set", f"<publish xmlns='{M}' device='{self.id}'{attr}>" + "".join(f"<key-package>{k}</key-package>" for k in l[1:])
                          + f"<key-package last-resort='true'>{l[0]}</key-package></publish>")
        return int(r[0].get("available"))

    # Incoming

    def handle(self, el):
        frm = el.get("from")
        in_space = "@groups." in (frm or "")
        if not self.accepting or not in_space and "/" in (frm or "/") and el.find(f"{{{M}}}encrypted") is None:
            return
        for c in el:
            if not c.tag.startswith("{" + M):
                continue
            name = c.tag.split("}")[1]
            conv = c.get("with") or (frm if frm != self.bare else None)
            try:
                if name == "encrypted":
                    self.decrypt(el, c, frm if in_space else frm.split("/")[0])
                elif conv:
                    self.apply(name, c, conv)
            except RuntimeError as e:
                self.problems.append(f"{name}: {e}")

    def epoch(self, conv):
        return self.m("epoch", conv=conv)["epoch"]

    def group_id(self, conv):
        return self.m("epoch", conv=conv)["group_id"]

    def pending_proposals(self, conv):
        return self.m("epoch", conv=conv)["pending"]

    def committed(self, reply, conv):
        """The proposals for the new epoch come with the result"""
        self.follow_up = reply[0].findall("{*}proposals/{*}proposal")
        if self.follow_up:
            self.apply("proposals", reply[0].find("{*}proposals"), conv)

    def apply(self, name, c, conv):
        own, ep = self.epoch(conv), int(c.get("epoch") or 0)
        if name == "proposals" and own == ep:
            self.m("proposals", conv=conv, list=[p.text for p in c])
        elif name == "commit" and own == ep:
            self.m("process", conv=conv, handshake=blob(c, "handshake"))
        elif name == "welcome" and self.id in [d.get("id") for d in c.findall("{*}device")]:
            self.m("forget", conv=conv)
            self.m("join", conv=conv, welcome=blob(c, "welcome-message"), tree=blob(c, "tree"))
        elif name == "reset" and c.get("group-id") == self.group_id(conv):
            self.m("forget", conv=conv)
            self.reset_seen.add(conv)

    def decrypt(self, el, c, conv):
        id_ = el.get("id")
        if id_ in self.sent:
            self.plain[id_] = self.sent[id_]
            return
        r = self.m("decrypt", conv=mls_group_of(conv), data=c.text)
        assert base64.b64decode(r["aad"])[2:].decode() == id_, "wrong stanza binding"
        text = r["text"]
        if "@groups." in conv:
            to, text = text.split("|", 1)
            assert to == conv, "written for another channel"
        self.plain[id_] = text

    # Requests to a Delivery Service

    def ds(self, conv):
        """Address of the Delivery Service, and the 'with' attribute"""
        if "@groups." in conv:
            return conv, ""
        h = lambda j: hashlib.sha256(j.encode()).digest()
        return min(self.bare, conv, key=h), f" with='{conv}'"

    async def start(self, conv):
        """Creates the MLS group and commits what the server proposes"""
        to, w = self.ds(conv)
        p = (await self.iq("get", f"<parameters xmlns='{M}'{w}/>", to))[0]
        gi = self.m("create", conv=conv, extensions=p.find("{*}extensions").text, group_id=p.get("group-id"))["group_info"]
        r = (await self.iq("set", f"<create xmlns='{M}'{w}><group-info>{gi}</group-info></create>", to))[0]
        self.m("proposals", conv=conv, list=[x.text for x in r])
        return len(r)

    async def commit(self, conv, **misbehave):
        to, w = self.ds(conv)
        try:  # What was sent before the answer has arrived by then: a commit may miss new proposals
            await self.iq("get", f"<state xmlns='{M}'{w}/>", to)
        except Error:
            pass
        ep = self.epoch(conv)
        c = self.m("commit", conv=conv, **misbehave)

        def accepted(reply):
            self.m("merge", conv=conv)
            self.committed(reply, conv)
        try:
            r = await self.iq("set", self.commit_xml(c, ep, w), to, accepted)
        except Error:
            self.m("clear", conv=conv)
            raise
        assert int(r[0].get("epoch")) == ep + 1
        return ep + 1

    def commit_xml(self, c, ep, w):
        welcome = f"<welcome-message>{c['welcome']}</welcome-message>" if c.get("welcome") else ""
        return f"<commit xmlns='{M}'{w} epoch='{ep}'><handshake>{c['handshake']}</handshake>{welcome}<group-info>{c['group_info']}</group-info></commit>"

    async def returns(self):
        """What a client sends on each new session"""
        r = (await self.iq("get", f"<devices xmlns='{M}' device='{self.id}'/>"))[0]
        return {d.get("id"): d.get("status") for d in r}

    async def rejoin(self, conv):
        to, w = self.ds(conv)
        s = (await self.iq("get", f"<state xmlns='{M}'{w}/>", to))[0]
        c = self.m("external", conv=conv, group_info=blob(s, "group-info"), tree=blob(s, "tree"))
        try:
            await self.iq("set", self.commit_xml(c, int(s.get("epoch")), w), to, lambda reply: self.committed(reply, conv))
        except Error:
            self.m("forget", conv=conv)
            raise

    async def commits(self, conv, after=None, group_id=None):
        to, w = self.ds(conv)
        after = self.epoch(conv) if after is None else after
        return (await self.iq("get", f"<commits xmlns='{M}'{w} after='{after}' group-id='{group_id or self.group_id(conv)}'/>", to))[0]

    async def catch_up(self, conv):
        """Processes the commits that this device has missed"""
        while True:
            r = await self.commits(conv)
            for c in r.findall("{*}commit"):
                self.m("proposals", conv=conv, list=[p.text for p in c.findall("{*}proposal")])
                self.m("process", conv=conv, handshake=blob(c, "handshake"))
            if self.epoch(conv) == int(r.get("epoch")):
                break
        if (p := r.find("{*}proposals")) is not None:
            self.apply("proposals", p, conv)
        return r

    def message(self, conv, text, hint="store", id_=None, data=None):
        """'conv' is an account, a channel, or a space, which stands for its first channel"""
        conv = channel_of(conv)
        content = f"{conv}|{text}" if "@groups." in conv else text  # <to/> in the envelope
        id_ = id_ or str(uuid.uuid4())
        aad = b64(bytes([1, len(id_)]) + id_.encode())
        data = data or self.m("encrypt", conv=mls_group_of(conv), text=content, aad=aad)["data"]
        self.sent[id_] = text
        type_ = "groupchat" if "@groups." in conv else "chat"
        self.w.write(f"<message type='{type_}' id='{id_}' to='{conv}'><encrypted xmlns='{M}'>{data}</encrypted><{hint} xmlns='{HINTS}'/></message>".encode())
        return id_, data

    async def reads(self, id_, text):
        for _ in range(150):
            if id_ in self.plain:
                assert self.plain[id_] == text
                return
            await asyncio.sleep(0.1)
        raise AssertionError(f"{self.full} can't read {text!r}: {self.problems}")

    async def at_epoch(self, conv, ep):
        for _ in range(150):
            if self.epoch(conv) == ep:
                return
            await asyncio.sleep(0.1)
        raise AssertionError(f"{self.full} is at epoch {self.epoch(conv)} of {conv}, not {ep}: {self.problems}")

    # Spaces

    async def change(self, group, xml):
        return (await self.iq("set", f"<change xmlns='{G}'>{xml}</change>", group))[0]

    async def state(self, group, attr=""):
        return (await self.iq("get", f"<state xmlns='{G}'{attr}/>", group))[0]

    async def entry(self, group, test, what="entry"):
        """Waits for an entry from this address, or in the log of this space, whose <entry/> fulfils the test"""
        m = await self.wait(lambda m: group in (m.get("from"), mls_group_of(m.get("from") or "")) and (x := m.find(f"{{{G}}}entry")) is not None and test(x, m), what)
        return m.find(f"{{{G}}}entry"), m

    async def spaces(self, ver=""):
        r = (await self.iq("get", f"<spaces xmlns='{G}'{ver}/>"))[0]
        return {g.get("jid"): g for g in r}, r

    async def befriend(self, other):
        """Mutual subscription, so that invitations are accepted automatically"""
        for a, b in ((self, other), (other, self)):
            a.w.write(f"<presence type='subscribe' to='{b.bare}'/>".encode())
        await asyncio.sleep(0.4)
        for a, b in ((self, other), (other, self)):
            a.w.write(f"<presence type='subscribed' to='{b.bare}'/>".encode())
        for a, b in ((self, other), (other, self)):
            for _ in range(100):
                r = await a.iq("get", "<query xmlns='jabber:iq:roster'/>")
                if any(i.get("jid") == b.bare and i.get("subscription") == "both" for i in r[0]):
                    break
                await asyncio.sleep(0.1)
            else:
                raise AssertionError("no subscription")

    # Calls

    async def join_call(self, group, session=None, attr=""):
        session = session or secrets.token_hex(16)
        r = (await self.iq("set", f"<join xmlns='{C}' device='{self.id}' session='{session}'{attr}/>", channel_of(group)))[0]
        assert r.get("session") == session
        return session, r

    def call_key(self, conv, call, participant):
        """The media key of a participant in the current epoch, as text, and its index"""
        v = lambda b: bytes([len(b)]) + b
        jid, device, session = participant.get("jid"), participant.get("device"), participant.get("session")
        channel = channel_of(conv)
        context = b"\x01" + v(channel.encode()) + v(call.encode()) + v(jid.encode()) + bytes.fromhex(device) + bytes.fromhex(session)
        r = self.m("export", conv=mls_group_of(channel), label="XMPP-MLS Call v1", context=b64(context), length=32)
        return r["secret"], r["epoch"] % 16
