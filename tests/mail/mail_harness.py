"""Three federated Prosody servers and clients for Mail Topics.

a.test (127.0.0.1) hosts mail.a.test, b.test (127.0.0.2) hosts mail.b.test. Both have certificates of a test CA. c.test (127.0.0.3) has one that
nobody trusts, so it is only known by Server Dialback. Its service is mail.xmpp.c.test, two levels
below the domain of its users.
"""
import asyncio, base64, datetime, hashlib, json, os, secrets, socket, ssl, subprocess, sys, urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import harness
from harness import Device, Error, b64

N, M = "urn:xmpp:mail-topics:1", harness.M
T, TM = "{" + N + "}", "{" + M + "}"
LABEL = "XMPP Mail Topic Key v1"
harness.IPS.update({"a.test": "127.0.0.1", "b.test": "127.0.0.2", "c.test": "127.0.0.3"})
NAMES = {"a.test": ["a.test", "mail.a.test", "upload.a.test", "inside.a.test"], "b.test": ["b.test", "mail.b.test"], "c.test": ["c.test", "mail.xmpp.c.test"]}
# The names exist only here. Prosody finds them through the file 'hosts' of each server.
system_lookup = socket.getaddrinfo
socket.getaddrinfo = lambda name, *a, **b: system_lookup(next((harness.IPS[h] for h, n in NAMES.items() if name in n), name), *a, **b)
sha = lambda b: b64(hashlib.sha256(b).digest())
bin_ = base64.b64decode
url64 = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
unurl = lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))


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
        ip = harness.IPS[host]
        certs = "\n".join(f'  ["{n}"] = {{ certificate = "{root}/certs/{n}.crt", key = "{root}/certs/{n}.key" }};' for n in NAMES[host])
        tls = lambda n: f'  ssl = {{ certificate = "{root}/certs/{n}.crt", key = "{root}/certs/{n}.key" }}\n'
        service = NAMES[host][1]
        component = f'''Component "{service}" "mail_service"
  http_external_url = "https://{service}:5281/"
  modules_enabled = {{ "mail_test" }}
  {"mail_service_signing_key_days = 0.00002  mail_service_retention_days = 180" if host == "b.test" else ""}
{tls(service)}'''
        push = '"cloud_notify",' if a.push else ""
        open(self.dir + "/prosody.cfg.lua", "w").write(f'''
run_as_root = true
pidfile = "{self.dir}/prosody.pid"
data_path = "{self.dir}/data"
plugin_paths = {{ "{HERE}/../../modules", "{HERE}/../plugins" }}
mls_native_library = "{a.native}"
interfaces = {{ "{ip}" }}  local_interfaces = {{ "{ip}" }}
http_ports = {{ }}  https_ports = {{ 5281 }}  https_interfaces = {{ "{ip}" }}
log = {{ debug = "{self.dir}/debug.log" }}
modules_enabled = {{ "roster", "saslauth", "tls", "dialback", "disco", "presence", "message", "iq", "carbons", "mam", "blocklist", "smacks", {push} "admin_shell" }}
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
mls_claims_per_hour = 200
mail_service_prepare_timeout = 3  mail_service_ended_group_days = 0.000005
mail_retention_days = {a.retention}  mail_service_retention_days = {a.retention}
{a.extra}
VirtualHost "{host}"
  http_external_url = "https://{host}:5281/"
  modules_enabled = {{ "mail_accounts", "recovery_code", "mail_test" }}
  {"mail_max_file = 11500000" if host == "c.test" else ""}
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


upload = certs = None  # set by mail_run.py


def sign(header, payload, signer):
    """A JSON Web Signature in the compact form"""
    text = f"{url64(json.dumps(header, separators=(',', ':')).encode())}.{url64(payload)}"
    return f"{text}.{url64(signer(text.encode()))}"


def verify(jws, typ, key):
    """The payload. 'key' gets the header and returns the public key."""
    text, _, signature = jws.rpartition(".")
    header, payload = map(unurl, text.split("."))
    header = json.loads(header)
    assert header["alg"] == "Ed25519" and header["typ"] == typ, header
    Ed25519PublicKey.from_public_bytes(key(header)).verify(unurl(signature), text.encode())
    return payload, header


CERTIFICATE = b"XMPP-Mail MailCertificate v1\0"


def certificate(raw, received):
    """Account, device, mail signature key and identity key of a valid MailCertificate"""
    n = raw[1]
    account, rest = raw[2:2 + n].decode(), raw[2 + n:]
    assert raw[0] == 1 and n < 64 and len(rest) == 16 + 32 + 32 + 8 + 64, "not a MailCertificate"
    device, key, identity = rest[:16].hex(), rest[16:48], rest[48:80]
    Ed25519PublicKey.from_public_bytes(identity).verify(raw[-64:], CERTIFICATE + raw[:-64])
    assert int.from_bytes(rest[80:88], "big") <= datetime.datetime.fromisoformat(received.replace("Z", "+00:00")).timestamp() + 86400
    return account, device, key, identity


class Record:
    """An entry as a client sees it"""

    def __init__(self, el):
        self.jws = el.find(T + "record").text
        self.raw = unurl(self.jws.split(".")[1])
        self.id, self.doc = sha(self.jws.encode()), ET.fromstring(self.raw)
        assert self.doc.tag == T + "record"
        g = self.doc.get
        self.topic, self.side, self.part, self.number, self.author = g("topic"), g("side"), g("part"), int(g("number")), g("author")
        self.previous, self.ended, self.received = g("previous"), g("ended") == "true", g("received")
        self.gid, self.epoch, self.identity = g("group-id"), int(g("epoch")) if g("epoch") else None, g("identity-key")
        self.members = [m.get("jid") for m in self.doc.findall(T + "member")]
        self.since = {m.get("jid"): m.get("since") for m in self.doc.findall(T + "member") if m.get("since")}
        self.owner = next((m.get("jid") for m in self.doc.findall(T + "member") if m.get("owner") == "true"), None)
        self.changes = [c for c in self.doc if c.tag not in (T + "data", T + "file", T + "member")]
        self.change = self.changes[0].tag[len(T):] if self.changes else None
        self.meta = self.doc.find(T + "data")
        assert (self.meta is None) == (self.gid is None) == (self.identity is None)
        self.data_el, self.files, self.under = el.find(T + "data"), el.findall(T + "file"), el.get("topic")
        self.group = [c for c in el if c.tag in (T + "commit-file", TM + "commit", TM + "welcome")]
        self.stored_key = el.find(T + "topic-key")
        self.letter = self.text = self.kept = None

    def data(self):
        if self.data_el is None or self.kept:
            return self.kept
        self.kept = b64(content_of(self.data_el, self.meta))
        return self.kept

    def xml(self, key="", data=True):
        """The entry as a client would supply it"""
        d = data and self.data()
        return f"<entry xmlns='{N}'><record>{self.jws}</record>" + (f"<data>{d}</data>" if d else "") + key + "</entry>"


def content_of(el, check=None):
    raw = download(el.get("url"), certs) if el.get("url") else bin_(el.text)
    check = el if check is None and el.get("url") else check
    assert check is None or len(raw) == int(check.get("size")) and sha(raw) == check.get("sha256"), "data doesn't agree with its hash"
    return raw


def commit_of(el):
    """What a <commit-file/> contains, or the element itself"""
    if el.tag != T + "commit-file":
        return el
    commit = ET.fromstring(content_of(el))
    assert commit.tag == TM + "commit"
    return commit


class Mail(Device):
    """A client that keeps its mail and checks what the specification tells it to check"""
    mail_keys = {}  # of the accounts; clients would hand them on by chat
    services = {}  # signing keys of the services
    devices = {}  # MLS signature key: account and device, as in the DeviceCertificate
    stores_keys = True

    def handle(self, el):
        pass  # the Device of the other tests takes part in chats

    async def setup(self, first=True, packages=30, mail=True, reset=False):
        await self.connect()
        self.identity = self.bare
        if reset:  # starts over with a new identity key
            self.identity += "/" + self.resource
        self.key = self.m("device", account=self.bare)["key"]
        await self.iq("get", f"<devices xmlns='{M}'/>")
        if first or reset:
            Device.identities[self.identity] = harness.mls("identity", name=self.identity)["public"]
        self.pub = Device.identities[self.identity]
        self.cert = self.m("certify", identity=self.identity, account=self.bare, device=self.id)["certificate"]
        await self.iq("set", self.registration("reset-identity") if reset else self.registration())
        Mail.devices[self.key] = self.bare, self.id, self.pub
        # Without the identity key, a client would get this certificate by chat
        self.mail_key = Ed25519PrivateKey.generate()
        account = self.bare.encode()
        tbs = bytes([1, len(account)]) + account + bytes.fromhex(self.id) + self.mail_key.public_key().public_bytes_raw() + bin_(self.pub) + (1_700_000_000).to_bytes(8, "big")
        self.mail_cert = tbs + bin_(self.m("sign_identity", identity=self.identity, data=b64(CERTIFICATE + tbs))["signature"])
        if packages:
            await self.publish(packages)
        if first and mail:
            k = (await self.iq("get", f"<mail-key xmlns='{N}'/>"))[0]
            assert k.get("id") is None and not k.text
            Mail.mail_keys[self.bare] = secrets.token_hex(16), secrets.token_bytes(32)
            await self.iq("set", self.mail_key_xml())
        self.lock, self.repeated = asyncio.Lock(), None
        self.cursor, self.threads, self.entries, self.items, self.keys = None, {}, {}, [], {}
        return self

    def mail_key_xml(self, id_=None, attr="", size=76):
        self.backup = b64(secrets.token_bytes(size))
        return f"<mail-key xmlns='{N}' id='{id_ or self.mail_keys[self.bare][0]}'{attr}>{self.backup}</mail-key>"

    # Keys

    def wrapping_key(self):
        return HKDF(SHA256(), 32, None, b"XMPP Mail Topic Keys v1").derive(self.mail_keys[self.bare][1])

    def key_xml(self, topic, side, gid, epoch, key, attr=""):
        s = f" side='{side}'" if side else ""
        return f"<topic-key topic='{topic}'{s} group-id='{gid}' epoch='{epoch}'{attr}>{b64(aes_key_wrap(self.wrapping_key(), key))}</topic-key>"

    async def store_key(self, topic, side, gid, epoch, key):
        self.keys[gid, epoch] = key
        if not self.stores_keys:
            return
        await self.iq("set", f"<topic-keys xmlns='{N}' mail-key='{self.mail_keys[self.bare][0]}'>{self.key_xml(topic, side, gid, epoch, key)}</topic-keys>")

    async def service_keys(self, service):
        r = (await self.iq("get", f"<signing-keys xmlns='{N}'/>", service))[0]
        for k in r:
            thumbprint = hashlib.sha256(f'{{"crv":"Ed25519","kty":"OKP","x":"{url64(bin_(k.text))}"}}'.encode()).digest()
            assert k.get("id") == url64(thumbprint)
        Mail.services[service] = {k.get("id"): bin_(k.text) for k in r}
        return r

    # The MLS group of a thread

    address = staticmethod(lambda topic, side: f"{topic}/{side}" if side else topic)

    async def new_epoch(self, topic, side):
        """Stores the topic key of the current epoch"""
        conv = self.address(topic, side)
        e = self.m("epoch", conv=conv)
        if (e["group_id"], e["epoch"]) not in self.keys:
            k = self.m("export", conv=conv, label=LABEL, context="", length=32)["secret"]
            await self.store_key(topic, side, e["group_id"], e["epoch"], bin_(k))

    def check_members(self, conv, members):
        accounts = {a for _, a, _ in self.m("members", conv=conv)["list"]}
        assert accounts <= set(members), f"{accounts} are in the group, but the members are {members}"
        identities = {(Mail.devices[k][0], Mail.devices[k][2]) for _, _, k in self.m("members", conv=conv)["list"]}
        assert len(identities) == len(accounts), "an account has two identity keys in the group"

    async def follow(self, topic, side, gid, changes):
        """Applies the <commit/> and <welcome/> elements of an entry or of <prepared/>"""
        conv = self.address(topic, side)
        for c in changes:
            c = commit_of(c)
            same = self.group_id(conv) == gid
            if c.tag == TM + "commit" and same and self.epoch(conv) == int(c.get("epoch")):
                if p := c.findall(TM + "proposal"):
                    self.m("proposals", conv=conv, list=[x.text for x in p])
                if not self.m("process", conv=conv, handshake=b64(content_of(c.find(TM + "handshake"))))["active"]:
                    self.m("forget", conv=conv)
                    continue
                await self.new_epoch(topic, side)
            elif c.tag == TM + "welcome" and self.id in [d.get("id") for d in c.findall(TM + "device")]:
                if same and self.epoch(conv) >= int(c.get("epoch")):
                    continue  # joined by itself, or this is a repetition
                self.m("join", conv=conv, welcome=b64(content_of(c.find(TM + "welcome-message"))), tree=b64(content_of(c.find(TM + "tree"))))
                await self.new_epoch(topic, side)

    async def join(self, topic, side):
        """An external commit. A Welcome in the mailbox comes first, or the topic key of its epoch would be lost."""
        conv = self.address(topic, side)
        before = self.epoch(conv)
        await self.fetch_locked()
        if self.epoch(conv) != before:
            return
        s = (await self.iq("get", f"<state xmlns='{M}'/>", conv))[0]
        c = self.m("external", conv=conv, group_info=b64(content_of(s.find(TM + "group-info"))), tree=b64(content_of(s.find(TM + "tree"))))
        await self.iq("set", f"<commit xmlns='{M}' epoch='{s.get('epoch')}'><handshake>{c['handshake']}</handshake><group-info>{c['group_info']}</group-info></commit>", conv)
        await self.new_epoch(topic, side)

    def prepare_xml(self, topic, change="", side=None, to=()):
        conv = self.address(topic, side)
        e = self.m("epoch", conv=conv)
        a = (f" side='{side}'" if side else "") + (f" group-id='{e['group_id']}' epoch='{e['epoch']}'" if e["group_id"] else "")
        recipients = "".join(f"<to jid={quoteattr(j)}/>" for j in to) if "<start/>" in change else ""
        return f"<prepare xmlns='{N}' device='{self.id}'{a}>{change}{recipients}</prepare>"

    async def prepare(self, topic, change="", side=None, to=()):
        """Returns the MLS part of the request, the topic key, group ID and epoch for the letter"""
        conv = self.address(topic, side)
        while True:
            p = (await self.iq("set", self.prepare_xml(topic, change, side, to), topic))[0]
            if p.get("join") != "true":
                break
            await self.join(topic, side)
        self.refused = [x.get("jid") for x in p.findall(T + "refused")]
        self.no_device = [x.get("jid") for x in p.findall(T + "no-device")]
        self.prepared = p
        await self.follow(topic, side, self.group_id(conv), p)
        xml, params, proposals = "", p.find(TM + "parameters"), p.find(TM + "proposals")
        if (f := p.find(T + "proposals-file")) is not None:
            proposals = ET.fromstring(content_of(f))
        if params is not None:
            self.m("forget", conv=conv)
            c = self.m("create", conv=conv, extensions=params.find(TM + "extensions").text, group_id=params.get("group-id"))
            xml = f"<create xmlns='{M}'><group-info>{c['group_info']}</group-info></create>"
        gid, epoch = self.group_id(conv), self.epoch(conv)
        if proposals is not None:
            assert int(proposals.get("epoch")) == epoch
            self.m("proposals", conv=conv, list=[x.text for x in proposals])
            c, k, epoch = self.commit(conv, epoch)
            return xml + c, k, gid, epoch
        return xml, bin_(self.m("export", conv=conv, label=LABEL, context="", length=32)["secret"]), gid, epoch

    def commit(self, conv, epoch):
        c = self.m("commit", conv=conv, label=LABEL)
        w = f"<welcome-message>{c['welcome']}</welcome-message>" if c["welcome"] else ""
        return f"<commit xmlns='{M}' epoch='{epoch}'><handshake>{c['handshake']}</handshake>{w}<group-info>{c['group_info']}</group-info></commit>", bin_(c["secret"]), epoch + 1

    # Reading

    async def check(self, r):
        """Signature of the record, and the letter if its key is known"""
        service = r.topic.split("@")[1]
        kid = json.loads(unurl(r.jws.split(".")[0]))["kid"]
        if kid not in Mail.services.get(service, {}):
            await self.service_keys(service)
        verify(r.jws, "xmpp-mail-record", lambda h: Mail.services[service][h["kid"]])
        if r.stored_key is not None and (r.gid, r.epoch) not in self.keys:
            assert (r.stored_key.get("group-id"), int(r.stored_key.get("epoch"))) == (r.gid, r.epoch)
            self.keys[r.gid, r.epoch] = aes_key_unwrap(self.wrapping_key(), bin_(r.stored_key.text))
        if r.meta is None or r.letter is not None or r.data_el is None or (r.gid, r.epoch) not in self.keys:
            return
        data = bin_(await asyncio.to_thread(r.data))
        key = aes_key_unwrap(self.keys[r.gid, r.epoch], bin_(r.meta.get("key")))
        assert sha(key) == r.meta.get("key-hash")
        plain = AESGCM(key).decrypt(data[:12], data[12:], None)
        assert len(plain) % 2048 == 0
        signer = lambda h: certificate(unurl(h["cert"]), r.received)[2]
        letter, header = verify(plain.decode().rstrip(" "), "xmpp-mail-letter", signer)
        account, device, _, identity = certificate(unurl(header["cert"]), r.received)
        assert account == r.author and b64(identity) == r.identity
        conv = self.address(r.topic, r.side)
        if self.group_id(conv) == r.gid and self.epoch(conv) == r.epoch:
            assert (account, device, b64(identity)) in [Mail.devices[k] for _, _, k in self.m("members", conv=conv)["list"]]
        r.letter = ET.fromstring(letter)
        assert r.letter.get("topic") == r.topic and r.letter.get("side") == r.side and [t.get("jid") for t in r.letter.findall(T + "to")] == r.members
        r.keys = r.letter.find(T + "topic-keys")
        if (c := r.letter.find(T + "content")) is not None:
            content, header2 = verify(c.text, "xmpp-mail-content", signer)
            assert header2["cert"] == header["cert"]
            r.text = ET.fromstring(content).find(T + "text").text
        if r.keys is not None and r.author != self.bare:
            for k in r.keys:
                name = k.get("group-id"), int(k.get("epoch"))
                if name not in self.keys:
                    await self.store_key(r.topic, r.keys.get("side"), *name, bin_(k.text))
            for x in [x for l in (*self.threads.values(), *self.entries.values()) for x in l]:
                await self.check(x)

    async def fetch(self):
        """Downloads what is new in the mailbox. Returns the new entries."""
        async with self.lock:
            return await self.fetch_locked()

    async def fetch_locked(self):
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
                assert r.gid or not r.group
                await self.follow(r.topic, r.side, r.gid, r.group)
                if r.group and self.epoch(self.address(r.topic, r.side)) == r.epoch:
                    self.check_members(self.address(r.topic, r.side), r.members)
                await self.check(r)
                name = (r.under, r.side)
                thread = self.threads.setdefault(name, [])
                if r.id not in [x.id for x in thread]:
                    # Earlier entries come after newer ones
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
        seen = [r for t in (*self.threads.values(), *self.entries.values()) for r in t] if known else []
        while True:
            seen += await self.fetch()
            for r in seen:
                if test(r):
                    return r
            if asyncio.get_running_loop().time() > end:
                raise AssertionError(f"{self.full}: no {what}; there is {[(r.under, r.number, r.change, r.text) for r in seen]}")
            await asyncio.sleep(0.15)

    async def reads(self, text, timeout=15):
        return await self.until(lambda r: r.text == text, text, timeout, True)

    def last(self, topic, side=None):
        return self.threads[topic, side][-1]

    # Writing

    def seal(self, topic, text, to, change="", side=None, topic_key=bytes(32), keys="", subject="Cabin", cert=None, signer=None):
        header = lambda typ: {"alg": "Ed25519", "typ": typ, "cert": url64(cert or self.mail_cert)}
        signer = signer or self.mail_key.sign
        inner = f"<content xmlns='{N}' from='{self.bare}' sent='2026-12-27T20:14:05Z'><text>{escape(text)}</text></content>" if text else None
        content = f"<content>{sign(header('xmpp-mail-content'), inner.encode(), signer)}</content>" if inner else ""
        s = f" side='{side}'" if side else ""
        recipients = "".join(f"<to jid={quoteattr(j)}/>" for j in to)
        letter = f"<letter xmlns='{N}' topic='{topic}'{s} sent='2026-12-27T20:14:05Z'><subject>{subject}</subject>{change}{keys}{recipients}{content}</letter>"
        jws = sign(header("xmpp-mail-letter"), letter.encode(), signer).encode()
        key, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
        return {"data": nonce + AESGCM(key).encrypt(nonce, jws + b" " * (-len(jws) % 2048), None), "key": b64(aes_key_wrap(topic_key, key)), "key-hash": sha(key)}

    def post_xml(self, topic, text, to, change="", side=None, files="", extra="", url=False, prepared=None, keys=""):
        """The request. Without 'prepared', it has an epoch that can't be right."""
        mls, topic_key, gid, epoch = prepared or ("", bytes(32), b64(bytes(24)), 1)
        s = self.seal(topic, text, to, change, side, topic_key, keys)
        recipients = "".join(f"<to jid='{j}'/>" for j in to)
        a = f"key='{s['key']}' key-hash='{s['key-hash']}'"
        if url:
            data = f"<data {a} size='{len(s['data'])}' sha256='{sha(s['data'])}' url='{upload.put(s['data'])}'/>"
        else:
            data = f"<data {a}>{b64(s['data'])}</data>"
        a = f" side='{side}'" if side else ""
        return f"<post xmlns='{N}'{a} group-id='{gid}' epoch='{epoch}'>{change}{extra}{recipients}{data}{files}{mls}</post>"

    def undo(self, topic, side, prepared):
        conv = self.address(topic, side)
        if self.group_id(conv):
            self.m("forget" if "<create " in prepared[0] else "abandon", conv=conv)

    async def accepted(self, topic, side, prepared):
        """After a result to a post"""
        if "<commit " in prepared[0]:
            self.m("merge", conv=self.address(topic, side))
        await self.new_epoch(topic, side)

    async def post(self, topic, text, to, change="", side=None, at_once=False, **more):
        """Prepares a letter and sends it. With 'at_once', it tries without preparing first."""
        async with self.lock:
            self.repeated = None
            for attempt in range(8):
                conv = self.address(topic, side)
                if at_once and attempt == 0 and self.group_id(conv):
                    prepared = "", bin_(self.m("export", conv=conv, label=LABEL, context="", length=32)["secret"]), self.group_id(conv), self.epoch(conv)
                else:
                    prepared = await self.prepare(topic, change, side, to)
                try:
                    r = await self.iq("set", self.post_xml(topic, text, to, change, side, prepared=prepared, **more), topic)
                    break
                except Error as e:
                    self.undo(topic, side, prepared)
                    if e.app not in ("stale-epoch", "proposals-pending"):
                        raise
                    self.repeated = e.app
            else:
                raise AssertionError(f"{self.full}: gave up on {text}: {e}")
            await self.accepted(topic, side, prepared)
            self.posted = r[0]
            record = Record(r[0][0])
            await self.check(record)
            return record

    async def refused_post(self, condition, topic, text, to, change="", side=None, app=None, **more):
        """A letter that was prepared properly and has to be refused"""
        async with self.lock:
            prepared = await self.prepare(topic, change, side, to)
            e = await self.fails(condition, "set", self.post_xml(topic, text, to, change, side, prepared=prepared, **more), topic, app)
            self.undo(topic, side, prepared)
            return e

    async def start(self, text, *others, service="mail.a.test", **more):
        topic = "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(20)) + "@" + service
        return topic, await self.post(topic, text, [self.bare, *(o.bare for o in others)], "<start/>", **more)

    async def hand_over(self, topic, records, receiver, side=None):
        """Sends the topic keys of these letters in a side letter"""
        s = f" side='{side}'" if side else ""
        epochs = {(r.gid, r.epoch) for r in records if r.gid}
        keys = "".join(f"<topic-key group-id='{g}' epoch='{e}'>{b64(self.keys[g, e])}</topic-key>" for g, e in epochs)
        return await self.post(topic, None, [self.bare, receiver.bare], "<start/>", secrets.token_hex(8), keys=f"<topic-keys{s}>{keys}</topic-keys>")

    async def history(self, topic, attr=""):
        r = [Record(e) for e in (await self.iq("get", f"<history xmlns='{N}' {attr}/>", topic))[0]]
        for x in r:
            assert not x.group
            await self.check(x)
        return r

    async def leave(self, topic, attr=""):
        await self.iq("set", f"<leave xmlns='{N}' topic='{topic}'{attr}/>")

    async def topic(self, topic, attr="", xml=""):
        return await self.iq("set", f"<topic xmlns='{N}' jid='{topic}' {attr}>{xml}</topic>")

    async def run_tasks(self, *hosts):
        for h in hosts:
            await self.iq("set", "<run xmlns='urn:test:mail'/>", h)
