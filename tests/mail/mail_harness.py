"""Three federated Prosody servers and clients for Mail Topics.

a.test (127.0.0.1) hosts mail.a.test, b.test (127.0.0.2) hosts mail.b.test and the key
directory keys.b.test. Both have certificates of a test CA. c.test (127.0.0.3) has one that
nobody trusts, so it is only known by Server Dialback. Its service is mail.xmpp.c.test, two levels
below the domain of its users.
"""
import asyncio, base64, hashlib, json, os, secrets, socket, ssl, subprocess, sys, urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import harness
from harness import Client, Error, b64

N = "urn:xmpp:mail-topics:0"
T = "{" + N + "}"
NH = "urn:xmpp:mail-history:0"
TH = "{" + NH + "}"
harness.IPS.update({"a.test": "127.0.0.1", "b.test": "127.0.0.2", "c.test": "127.0.0.3"})
NAMES = {"a.test": ["a.test", "mail.a.test", "upload.a.test", "inside.a.test"], "b.test": ["b.test", "mail.b.test", "keys.b.test"], "c.test": ["c.test", "mail.xmpp.c.test"]}
# The names exist only here. Prosody finds them through the file 'hosts' of each server.
system_lookup = socket.getaddrinfo
socket.getaddrinfo = lambda name, *a, **b: system_lookup(next((harness.IPS[h] for h, n in NAMES.items() if name in n), name), *a, **b)
sha = lambda b: b64(hashlib.sha256(b).digest())
bin_ = base64.b64decode


def make_certificates(root):
    def run(*a):
        subprocess.run(["openssl", *a], check=True, capture_output=True)
    d = root + "/certs"
    os.makedirs(d)
    for ca in ("ca", "other"):
        run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", f"/CN={ca}", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", f"{d}/{ca}.key", "-out", f"{d}/{ca}.pem")
    for host, names in NAMES.items():
        ca = "other" if host == "c.test" else "ca"
        for name in names:
            open(f"{d}/{name}.ext", "w").write(f"subjectAltName=DNS:{name}\n")
            run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", f"/CN={name}", "-keyout", f"{d}/{name}.key", "-out", f"{d}/{name}.csr")
            run("x509", "-req", "-in", f"{d}/{name}.csr", "-CA", f"{d}/{ca}.pem", "-CAkey", f"{d}/{ca}.key", "-days", "2", "-extfile", f"{d}/{name}.ext", "-out", f"{d}/{name}.crt")
    return d


class Server:
    def __init__(self, host, root, users, a):
        self.host, self.dir, self.prosody = host, f"{root}/{host}", a.prosody.split()
        os.makedirs(self.dir + "/data")
        accounts = f"{self.dir}/data/{host.replace('.', '%2e')}/accounts"
        os.makedirs(accounts)
        for u in users:
            open(f"{accounts}/{u.replace('-', '%2d')}.dat", "w").write('return { ["password"] = "x" };')
        open(self.dir + "/hosts", "w").write("".join(f"{harness.IPS[h]} {' '.join(n)}\n" for h, n in NAMES.items()))
        ip, letter = harness.IPS[host], host[0]
        certs = "\n".join(f'  ["{n}"] = {{ certificate = "{root}/certs/{n}.crt", key = "{root}/certs/{n}.key" }};' for n in NAMES[host])
        tls = lambda n: f'  ssl = {{ certificate = "{root}/certs/{n}.crt", key = "{root}/certs/{n}.key" }}\n'
        service = NAMES[host][1]
        component = f'''Component "{service}" "mail_service"
  http_external_url = "https://{service}:5281/"
  modules_enabled = {{ "mail_test" }}
  mail_service_directories = {{ {'"keys.b.test"' if letter == "a" else ""} }}
  mail_service_history = {"false" if letter == "c" else "true"}
{tls(service)}'''
        if letter == "b":
            component += f'Component "keys.b.test" "mail_directory"\n{tls("keys.b.test")}'
        push = '"cloud_notify",' if a.push else ""
        open(self.dir + "/prosody.cfg.lua", "w").write(f'''
run_as_root = true
pidfile = "{self.dir}/prosody.pid"
data_path = "{self.dir}/data"
plugin_paths = {{ "{HERE}/../../modules", "{HERE}/../plugins" }}
mail_native_library = "{a.native}"
interfaces = {{ "{ip}" }}  local_interfaces = {{ "{ip}" }}
http_ports = {{ }}  https_ports = {{ 5281 }}  https_interfaces = {{ "{ip}" }}
log = {{ debug = "{self.dir}/debug.log" }}
modules_enabled = {{ "roster", "saslauth", "tls", "dialback", "disco", "presence", "message", "iq", "carbons", "blocklist", "smacks", {push} "admin_shell" }}
c2s_require_encryption = false  s2s_require_encryption = true  s2s_secure_auth = false
allow_unencrypted_plain_auth = true  authentication = "internal_plain"
storage = {{ accounts = "internal", roster = "internal" }}
default_storage = "{a.storage}"
sql = {{ driver = "SQLite3", database = "prosody.sqlite" }}
unbound = {{ hoststxt = "{self.dir}/hosts" }}
certificates = "{root}/certs"
s2s_ssl = {{ cafile = "{root}/certs/ca.pem" }}
client_https_ssl = {{ cafile = "{root}/certs/ca.pem" }}
mail_trusted_upload_hosts = {{ "upload.a.test", "mail.a.test", "mail.b.test" }}
mail_startup_delay = 1  mail_service_startup_delay = 1
mail_service_deliver_timeout = 20
mail_backup_limit = 60000
mail_stranger_topics_per_day = 12
mail_service_max_letter = 200000  mail_service_max_file = 12000000
mail_retention_days = {a.retention}  mail_service_retention_days = {a.retention}
{a.extra}
VirtualHost "{host}"
  http_external_url = "https://{host}:5281/"
  modules_enabled = {{ "mail_accounts", "mail_test" }}
{tls(host)}{component}''')

    def start(self):
        self.proc = subprocess.Popen([*self.prosody, "--config", self.dir + "/prosody.cfg.lua", "-F"], stdout=open(self.dir + "/out.log", "a"), stderr=subprocess.STDOUT)

    def stop(self):
        self.proc.terminate()
        self.proc.wait(20)

    def problems(self):
        text = open(self.dir + "/debug.log", errors="replace").read().splitlines()
        return [l for l in text if "\terror\t" in l or "raceback" in l]


class Upload:
    """Stands in for HTTP File Upload: serves what tests put there at https://upload.a.test:5443/"""

    def __init__(self, certs):
        self.certs, self.files, self.asked = certs, {}, []

    async def start(self):
        c = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        c.load_cert_chain(self.certs + "/upload.a.test.crt", self.certs + "/upload.a.test.key")
        inside = {}

        def pick(sock, name, _):
            if name == "inside.a.test":
                sock.context = inside["c"]
        inside["c"] = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        inside["c"].load_cert_chain(self.certs + "/inside.a.test.crt", self.certs + "/inside.a.test.key")
        c.sni_callback = pick
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 5443, ssl=c)

    async def serve(self, r, w):
        try:
            path = (await r.readuntil(b"\r\n\r\n")).decode().split(" ")[1]
            self.asked.append(path)
            code, body, *head = self.files.get(path, (404, b""))
            w.write(f"HTTP/1.1 {code} X\r\nContent-Length: {len(body)}\r\n{''.join(head)}\r\n".encode() + body)
            await w.drain()
            w.close()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass

    def put(self, data, code=200, *head):
        path = "/" + secrets.token_hex(8)
        self.files[path] = code, data, *head
        return "https://upload.a.test:5443" + path


def download(url, certs):
    c = ssl.create_default_context(cafile=certs + "/ca.pem")
    c.load_verify_locations(certs + "/other.pem")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=c))
    with opener.open(url, timeout=20) as r:
        return r.read()


class Crypto:
    def __init__(self):
        self.p = subprocess.Popen(["node", HERE + "/mailclient.mjs"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def __call__(self, op, **args):
        self.p.stdin.write(json.dumps({"op": op, **args}) + "\n")
        self.p.stdin.flush()
        r = json.loads(self.p.stdout.readline())
        if "error" in r:
            raise RuntimeError(f"{op}: {r['error']}")
        return r


crypto = upload = certs = None  # set by mail_run.py


class Record:
    """An entry as a client sees it"""

    def __init__(self, el):
        r = el.find(T + "record")
        self.raw, self.signature = bin_(r.text), r.get("signature")
        self.id, self.doc = sha(self.raw), ET.fromstring(self.raw)
        assert self.doc.tag == T + "record"
        g = self.doc.get
        self.topic, self.side, self.part, self.number, self.author = g("topic"), g("side"), g("part"), int(g("number")), g("author")
        self.previous, self.ended = g("previous"), g("ended") == "true"
        self.members = [m.get("jid") for m in self.doc.findall(T + "member")]
        self.since = {m.get("jid"): m.get("since") for m in self.doc.findall(T + "member") if m.get("since")}
        self.owner = next((m.get("jid") for m in self.doc.findall(T + "member") if m.get("owner") == "true"), None)
        self.changes = [c for c in self.doc if c.tag not in (T + "data", T + "file", T + "member")]
        self.change = self.changes[0].tag[len(T):] if self.changes else None
        data = el.find(T + "data")
        self.keys = {k.get("from"): k.text for k in el.findall(T + "key")}
        self.key = next(iter(self.keys.values()), None)
        self.data_el, self.files, self.under = data, el.findall(T + "file"), el.get("topic")
        self.letter = self.text = self.kept = None

    def data(self):
        if self.data_el is None or self.kept:
            return self.kept
        raw = download(self.data_el.get("url"), certs) if self.data_el.get("url") else bin_(self.data_el.text)
        d = self.doc.find(T + "data")
        assert len(raw) == int(d.get("size")) and sha(raw) == d.get("sha256"), "letter doesn't agree with the record"
        self.kept = b64(raw)
        return self.kept

    def xml(self, key=None, signature=True, data=True):
        """The entry as a client would supply it"""
        s = f" signature='{self.signature}'" if signature and self.signature else ""
        d = data and self.data()
        return f"<entry xmlns='{N}'><record{s}>{b64(self.raw)}</record>" + (f"<key>{key}</key>" if key else "") + (f"<data>{d}</data>" if d else "") + "</entry>"


class Mail(Client):
    """A client that keeps its mail and checks what the specification tells it to check"""
    certificates = {}  # of accounts and services

    async def setup(self, first=True):
        await self.connect()
        if first:
            k = crypto("key", name=self.bare, jid=self.bare)
            self.certificate, self.fingerprint = k["certificate"], k["fingerprint"]
            await self.iq("set", f"<keys xmlns='{N}'><certificate>{self.certificate}</certificate><key-backup>{b64(b'backup')}</key-backup></keys>")
            Mail.certificates[self.bare] = self.certificate
        else:
            self.certificate = Mail.certificates[self.bare]
            await self.iq("get", f"<storage xmlns='{N}'/>")
        self.cursor, self.threads, self.entries, self.items = None, {}, {}, []
        return self

    async def service_certificate(self, service):
        if service not in Mail.certificates:
            Mail.certificates[service] = (await self.iq("get", f"<certificate xmlns='{N}'/>", service))[0].text
        return Mail.certificates[service]

    async def check(self, r):
        """Signature of the record, and the letter if there is one"""
        if r.signature:
            crypto("verify", certificate=await self.service_certificate(r.topic.split("@")[1]), data=b64(r.raw), signature=r.signature)
        if r.key:
            data = await asyncio.to_thread(r.data)
            for r.key in r.keys.values():  # the first that fits
                try:
                    o = crypto("open", name=self.bare, key=r.key, data=data, author=Mail.certificates[r.author], **{"key-hash": r.doc.find(T + "data").get("key-hash")})
                    break
                except RuntimeError as e:
                    problem = e
            else:
                raise problem
            r.letter = ET.fromstring(o["letter"])
            assert r.letter.get("topic") == r.topic and r.letter.get("side") == r.side
            r.text = ET.fromstring(o["content"]).find(T + "text").text if o.get("content") else None

    async def fetch(self):
        """Downloads what is new in the mailbox. Returns the new entries."""
        new = []
        while True:
            after = f" after='{self.cursor}'" if self.cursor else ""
            box = (await self.iq("get", f"<mailbox xmlns='{N}'{after}/>"))[0]
            self.gap = box.get("gap") == "true"
            self.cursor = box.get("cursor")
            for el in box:
                if el.tag != T + "entry":
                    self.items.append(el)
                    continue
                r = Record(el)
                await self.check(r)
                name = (r.under, r.side)
                thread = self.threads.setdefault(name, [])
                if r.id not in [x.id for x in thread]:
                    # Entries that were handed over later come after newer ones
                    if thread and r.previous == thread[-1].id or not thread:
                        thread.append(r)
                    else:
                        self.entries.setdefault(name, []).append(r)
                else:
                    thread[[x.id for x in thread].index(r.id)] = r
                new.append(r)
            if box.get("complete") == "true":
                return new

    async def until(self, test, what="entry", timeout=15, known=False):
        """Fetches until there is an entry for which test(record) holds. With 'known', it can be one that was fetched before."""
        end = asyncio.get_running_loop().time() + timeout
        seen = [r for t in self.threads.values() for r in t] if known else []
        while True:
            seen += await self.fetch()
            for r in seen:
                if test(r):
                    return r
            if asyncio.get_running_loop().time() > end:
                raise AssertionError(f"{self.full}: no {what}; there is {[(r.under, r.number, r.change, r.text) for r in seen]}")
            await asyncio.sleep(0.15)

    async def reads(self, text, timeout=15):
        for thread in [*self.threads.values(), *self.entries.values()]:
            for r in thread:
                if r.text == text:
                    return r
        return await self.until(lambda r: r.text == text, text, timeout)

    def last(self, topic, side=None):
        return self.threads[topic, side][-1]

    def seal(self, topic, text, to, change="", side=None, subject="Cabin"):
        content = f"<content xmlns='{N}' from='{self.bare}' sent='2026-12-27T20:14:05Z'><text>{escape(text)}</text></content>" if text else None
        s = f" side='{side}'" if side else ""
        recipients = "".join(f"<to jid={quoteattr(j)}/>" for j in to)
        letter = f"<letter xmlns='{N}' topic='{topic}'{s} sent='2026-12-27T20:14:05Z'><subject>{subject}</subject>{change}{recipients}CONTENT</letter>"
        return crypto("letter", name=self.bare, letter=letter, content=content, to=[Mail.certificates.get(j) for j in to])

    def post_xml(self, topic, text, to, change="", side=None, files="", extra="", url=False, sealed=None):
        s = sealed or self.seal(topic, text, to, change, side)
        recipients = "".join(f"<to jid='{j}'>{k}</to>" for j, k in zip(to, s["keys"]))
        if url:
            raw = bin_(s["data"])
            data = f"<data key-hash='{s['key-hash']}' size='{len(raw)}' sha256='{sha(raw)}' url='{upload.put(raw)}'/>"
        else:
            data = f"<data key-hash='{s['key-hash']}'>{s['data']}</data>"
        a = f" side='{side}'" if side else ""
        return f"<post xmlns='{N}'{a}>{change}{extra}{recipients}{data}{files}</post>"

    async def post(self, topic, text, to, change="", side=None, **more):
        r = await self.iq("set", self.post_xml(topic, text, to, change, side, **more), topic)
        record = Record(r[0][0])
        await self.check(record)
        return record

    async def start(self, text, *others, service="mail.a.test", **more):
        topic = "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(20)) + "@" + service
        return topic, await self.post(topic, text, [self.bare, *(o.bare for o in others)], "<start/>", **more)

    async def reseal(self, topic, records, receiver, side=None):
        keys = "".join(f"<key entry='{r.id}'>{crypto('reseal', name=self.bare, key=r.key, to=receiver.certificate)['key']}</key>" for r in records)
        s = f" side='{side}'" if side else ""
        return await self.iq("set", f"<reseal xmlns='{N}' jid='{receiver.bare}'{s}>{keys}</reseal>", topic)

    async def history(self, topic, attr=""):
        r = [Record(e) for e in (await self.iq("get", f"<history xmlns='{N}' {attr}/>", topic))[0]]
        for x in r:
            await self.check(x)
        return r

    async def leave(self, topic, attr=""):
        await self.iq("set", f"<leave xmlns='{N}' topic='{topic}'{attr}/>")

    async def topic(self, topic, attr="", xml=""):
        return await self.iq("set", f"<topic xmlns='{N}' jid='{topic}' {attr}>{xml}</topic>")

    async def run_tasks(self, *hosts):
        for h in hosts:
            await self.iq("set", "<run xmlns='urn:test:mail'/>", h)
