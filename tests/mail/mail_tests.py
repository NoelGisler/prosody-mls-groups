"""The scenarios. Each uses accounts of its own, so they run at the same time."""
import asyncio, hashlib, os, re, secrets, urllib.error
import xml.etree.ElementTree as ET
from cryptography.exceptions import InvalidSignature
import mail_harness as harness
from mail_harness import LABEL, M, N, T, TM, Mail, commit_of, Record, Error, b64, bin_, sha, download

side_id = lambda: secrets.token_hex(8)


def position(version, record, side=None):
    """An encrypted receipt. The server can't open it, so random bytes of the right size do."""
    data = b64(secrets.token_bytes(12 + 512 + 16))
    s = f" side='{side}'" if side else ""
    return f"<position xmlns='{N}'{s} version='{version}' group-id='{record.gid}' epoch='{record.epoch}'>{data}</position>"


def sent(xml):
    e = ET.fromstring(xml)
    return e.get("version"), e.get("epoch"), e.text


async def people(who, *hosts):
    return [await who(n, h).setup() for n, h in zip(("alice", "bob", "carol", "dave", "erin", "frank"), hosts)]


def bare(*clients):
    return [c.bare for c in clients]


async def says(sender, topic, text, to, *readers, **more):
    r = await sender.post(topic, text, bare(*to), **more)
    for x in readers:
        assert (await x.reads(text)).id == r.id
    return r


async def confirm(client, holds=""):
    """Says that everything that was fetched is stored"""
    await client.iq("get", f"<mailbox xmlns='{N}' after='{client.cursor}' max='0'>{holds}</mailbox>")


async def stored(asking, topic, of):
    """The position of a member as the topic has it"""
    reply = (await asking.iq("get", f"<positions xmlns='{N}'/>", topic))[0]
    return next((p for p in reply if p.get("jid") == of.bare), None)


async def positions_of(client, of, test):
    """Waits until the client is told a position for which test(position) holds"""
    def found(m):
        return next((p for p in m.findall(f"{T}positions/{T}position") if p.get("jid") == of.bare and test(p)), None)
    return found(await client.wait(lambda m: found(m) is not None, "position"))


async def become_unknown(topic, *clients):
    """Runs the daily tasks until the topic is deleted"""
    await asyncio.sleep(2.2)
    await clients[0].run_tasks(topic.split("@")[1])
    await clients[0].fails("item-not-found", "get", f"<history xmlns='{N}'/>", topic)


async def test_recovery_code(who, _):
    """The backup of the mail key is in the list of the Account Recovery Code"""
    alice, = await people(who, "a.test")
    rc, id_ = "urn:xmpp:recovery-code:0", "1" * 32

    async def listed():
        r = (await alice.iq("get", f"<code xmlns='{rc}'/>"))[0]
        return {b.get("protocol"): b.get("code") for b in r}
    assert await listed() == {N: None}
    await alice.iq("set", f"<code xmlns='{rc}' id='{id_}'/>")
    await alice.iq("set", f"<code xmlns='{rc}' id='{id_}'><backup protocol='{N}'/></code>")
    assert await listed() == {N: id_}
    await alice.iq("set", alice.mail_key_xml())
    assert await listed() == {N: None}


# Keys

async def test_mail_key(who, _):
    alice, bob = await people(who, "a.test", "b.test")
    get = lambda x: x.iq("get", f"<mail-key xmlns='{N}'/>")
    old = alice.mail_keys[alice.bare][0]
    k = (await get(alice))[0]
    assert k.get("id") == old and k.text == alice.backup
    await bob.fails("service-unavailable", "get", f"<mail-key xmlns='{N}'/>", alice.bare)
    await bob.fails("service-unavailable", "get", f"<mailbox xmlns='{N}'/>", alice.bare)
    laptop = await who("alice", "a.test", "laptop").setup(False)
    topic, first = await alice.start("Hello", bob)
    await alice.iq("set", f"<private xmlns='{N}' version='1'>{b64(b'x')}</private>")
    # A new backup of the same key, or another key
    await alice.iq("set", alice.mail_key_xml())
    new = secrets.token_hex(16)
    await alice.fails("conflict", "set", alice.mail_key_xml(new))
    await alice.fails("conflict", "set", alice.mail_key_xml(new, " replace='stolen'"))
    await alice.fails("conflict", "set", alice.mail_key_xml(new, f" replace='stolen' previous='{'0' * 32}'"))
    for xml in (alice.mail_key_xml("ABC"), alice.mail_key_xml(new, " replace='yes'"), alice.mail_key_xml(new, size=20)):
        await alice.fails("bad-request", "set", xml)
    await alice.iq("set", alice.mail_key_xml(new, f" replace='stolen' previous='{old}'", 124))
    assert (await laptop.wait(lambda m: m.find(T + "mail-key") is not None, "new mail key")).find(T + "mail-key").get("id") == new
    # Topic keys stay under the old key until they come under the new one
    keys = lambda x: x.iq("get", f"<topic-keys xmlns='{N}'/>")
    k = (await keys(alice))[0]
    assert k.get("complete") == "true" and [(x.get("mail-key"), x.get("topic"), x.get("group-id"), x.get("epoch")) for x in k] == [(old, topic, first.gid, str(first.epoch))]
    put = lambda id_, attr="": f"<topic-keys xmlns='{N}' mail-key='{id_}'>{alice.key_xml(topic, None, first.gid, first.epoch, secrets.token_bytes(32), attr)}</topic-keys>"
    await alice.fails("conflict", "set", put(old))
    await alice.iq("set", put(new))
    one = (await keys(alice))[0][0]
    assert one.get("mail-key") == new
    # The first one stays, unless it is wrong
    await alice.iq("set", put(new))
    assert (await keys(alice))[0][0].text == one.text
    await alice.iq("set", put(new, " replace='true'"))
    assert (await keys(alice))[0][0].text != one.text
    # Pages
    many = "".join(alice.key_xml(topic, "0123456789abcdef", b64(b"g"), i, bytes(32)) for i in range(5))
    await alice.iq("set", f"<topic-keys xmlns='{N}' mail-key='{new}'>{many}</topic-keys>")
    cursor, seen = "", []
    while True:
        k = (await alice.iq("get", f"<topic-keys xmlns='{N}' max='4'{cursor}/>"))[0]
        seen += [(x.get("side"), x.get("epoch")) for x in k]
        cursor = f" after='{k.get('cursor')}'"
        if k.get("complete") == "true":
            break
        assert len(k) == 4
    assert seen == [(None, str(first.epoch)), *(("0123456789abcdef", str(i)) for i in range(5))]
    for bad in (many.replace("epoch='1'", ""), many.replace(topic, "x"), re.sub(">[^<]+<", ">AAAA<", many)):
        await alice.fails("bad-request", "set", f"<topic-keys xmlns='{N}' mail-key='{new}'>{bad}</topic-keys>")
    # Starting over deletes what nobody can open
    await alice.iq("set", alice.mail_key_xml(old, " replace='lost'"))
    assert len((await keys(alice))[0]) == 0 and (await alice.iq("get", f"<private xmlns='{N}'/>"))[0].get("version") is None
    laptop.items = []
    await laptop.fetch()
    assert not [i for i in laptop.items if i.tag == T + "private"]


async def test_private_data(who, _):
    alice, = await people(who, "a.test")
    get = lambda: alice.iq("get", f"<private xmlns='{N}'/>")
    put = lambda v, t: f"<private xmlns='{N}' version='{v}'>{b64(t)}</private>"
    assert (await get())[0].get("version") is None
    await alice.fails("conflict", "set", put(2, b"x"))
    await alice.iq("set", put(1, b"one"))
    await alice.fails("conflict", "set", put(1, b"x"))
    await alice.iq("set", put(2, b"two"))
    p = (await get())[0]
    assert p.get("version") == "2" and bin_(p.text) == b"two"
    # Other devices learn of it, also those that were not connected, and also after the retention time
    laptop = await who("alice", "a.test", "laptop").setup(False)
    versions = lambda: [(i.get("version"), i.text) for i in laptop.items if i.tag == T + "private"]
    await laptop.fetch()
    assert versions() == [("2", None)]
    await alice.iq("set", put(3, b"three"))
    await laptop.wait(lambda m: m.find(T + "new") is not None, "announcement")
    await laptop.fetch()
    assert versions() == [("2", None), ("3", None)]
    await asyncio.sleep(2.2)
    await alice.run_tasks("a.test")
    laptop.cursor, laptop.items = None, []
    await laptop.fetch()
    assert versions() == [("3", None)]


async def test_limits(who, _):
    alice, = await people(who, "a.test")
    l = (await alice.iq("get", f"<limits xmlns='{N}'/>", "mail.a.test"))[0]
    assert l.get("max-letter") == "200000" and l.get("delivery") == "30"
    d = (await alice.iq("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", "mail.a.test"))[0]
    assert N in {f.get("var") for f in d} and ("collaboration", "mail-topics") in [(i.get("category"), i.get("type")) for i in d]
    # The service is found once, whether it is directly below the domain of the users or further down
    dave = await who("dave", "c.test").setup()
    for x, domain, service in ((alice, "a.test", "mail.a.test"), (dave, "c.test", "mail.xmpp.c.test")):
        items = (await x.iq("get", "<query xmlns='http://jabber.org/protocol/disco#items'/>", domain))[0]
        assert [i.get("jid") for i in items].count(service) == 1, ET.tostring(items)
    d = (await alice.iq("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", alice.bare))[0]
    assert N in [f.get("var") for f in d]
    s = (await alice.iq("get", f"<storage xmlns='{N}'/>"))[0]
    assert s.get("unfetched") == "keep" and s.get("backup-used") == "0"
    k = await alice.service_keys("mail.a.test")
    assert len(k) == 1 and k[0].get("from") and k[0].get("until") is None


# Topics

async def test_planning(who, _):
    """Requirements, situation 1: four friends find a week, decide, and end the topic"""
    all_ = alice, bob, carol, dave = await people(who, "a.test", "b.test", "c.test", "a.test")
    topic, first = await alice.start("Who is in?", bob, carol, dave)
    assert first.number == 1 and first.previous is None and first.owner == alice.bare and first.members == bare(*all_)
    for x in (bob, carol, dave, alice):
        assert (await x.reads("Who is in?")).id == first.id
    await bob.wait(lambda m: m.find(T + "new") is not None, "announcement")
    second = await says(bob, topic, "Me!", all_, alice, carol)
    assert second.previous == first.id and second.number == 2 and second.part == first.part
    # Two at the same time get an order that is the same for all
    await asyncio.gather(says(carol, topic, "Me too", all_), says(dave, topic, "I can't", all_))
    for x in all_:
        await x.reads("Me too"), await x.reads("I can't")
    orders = [[r.id for r in x.threads[topic, None]] for x in all_]
    assert orders[0] == orders[1] == orders[2] == orders[3] and len(orders[0]) == 4
    # The same request again leads to the same entry
    prepared = await alice.prepare(topic, "<end/>")
    xml = alice.post_xml(topic, "Booked", bare(*all_), "<end/>", prepared=prepared)
    a, b = await asyncio.gather(alice.iq("set", xml, topic), alice.iq("set", xml, topic))
    a, b = Record(a[0][0]), Record(b[0][0])
    assert a.id == b.id and a.ended and a.change == "end" and a.number == 5
    # A letter can still come, for example written before the end was known
    r = await says(bob, topic, "Great", all_)
    assert r.ended and r.number == 6 and r.previous == a.id
    r = await says(bob, topic, "One more thing", all_, carol, change="<reopen/>")
    assert not r.ended and r.change == "reopen"


async def test_refusals(who, _):
    alice, bob, carol, dave = await people(who, "a.test", "b.test", "a.test", "a.test")
    topic, first = await alice.start("Hello", bob)
    both = bare(alice, bob)
    post = lambda x, to, change="", t=topic: x.post_xml(t, "x", to, change)
    # For others, the topic doesn't exist
    for xml in (post(carol, [carol.bare]), post(carol, both), f"<history xmlns='{N}'/>", f"<positions xmlns='{N}'/>", f"<leave xmlns='{N}'/>"):
        type_ = "get" if "history" in xml or "positions" in xml else "set"
        a = await carol.fails("item-not-found", type_, xml, topic)
        b = await carol.fails("item-not-found", type_, xml, "q7m2x9k4t8v3w6z1c5b0@mail.a.test")
        assert ET.tostring(a.element) == ET.tostring(b.element)
    await carol.fails("conflict", "set", post(carol, [carol.bare], "<start/>"), topic, "address-taken")
    # Recipients have to be the members in their order
    for to in ([alice.bare], [*both, carol.bare], both[::-1]):
        e = await alice.fails("conflict", "set", post(alice, to), topic, "members-changed")
        assert Record(e.element.find(f"{T}members-changed/{T}entry")).id == first.id
    # Rights
    await bob.fails("forbidden", "set", post(bob, [bob.bare], f"<remove jid='{alice.bare}'/>"), topic)
    await bob.fails("forbidden", "set", post(bob, both, f"<owner jid='{bob.bare}'/>"), topic)
    await alice.fails("bad-request", "set", post(alice, both, f"<left jid='{bob.bare}'/>"), topic)
    await alice.fails("bad-request", "set", post(alice, both, "<end/><reopen/>"), topic)
    await alice.fails("bad-request", "set", post(alice, [*both, "Carol@a.test"], "<add jid='Carol@a.test' history='all'/>"), topic)
    await alice.fails("conflict", "set", post(alice, both, f"<add jid='{bob.bare}' history='all'/>"), topic, "members-changed")
    await alice.fails("bad-request", "set", post(alice, [*both, carol.bare], f"<add jid='{carol.bare}'/>"), topic)
    for change in (f"<add jid='{carol.bare}' history='some'/>", "<other xmlns='urn:test:other'/>"):
        await alice.fails("feature-not-implemented", "set", post(alice, [*both, carol.bare], change), topic)
    # A letter that can't be right, and preparing what isn't allowed
    xml = post(alice, both)
    for a, b in ((r" key='[^']+'", ""), (r" key-hash='[^']+'", ""), (r" key='[^']+'", " key='AAAA'"), (r" epoch='1'", ""), (r"<data.*</data>", "")):
        await alice.fails("bad-request", "set", re.sub(a, b, xml), topic)
    prepare = lambda x, change="", to=both, t=topic: x.prepare_xml(t, change, None, to)
    await carol.fails("item-not-found", "set", prepare(carol), topic)
    await bob.fails("forbidden", "set", prepare(bob, f"<remove jid='{alice.bare}'/>"), topic)
    await alice.fails("conflict", "set", prepare(alice, f"<add jid='{bob.bare}' history='all'/>"), topic, "members-changed")
    await alice.fails("bad-request", "set", prepare(alice).replace(alice.id, "x"), topic)
    await carol.fails("conflict", "set", prepare(carol, "<start/>", [carol.bare]), topic, "address-taken")
    # Starting
    new = "abcdefghij0123456789@mail.a.test"
    await alice.fails("jid-malformed", "set", post(alice, both, "<start/>", "short@mail.a.test"), "short@mail.a.test")
    await alice.fails("bad-request", "set", post(alice, both[::-1], "<start/>", new), new)
    await bob.fails("forbidden", "set", post(bob, both[::-1], "<start/>", new), new)
    await alice.fails("policy-violation", "set", post(alice, [alice.bare, *(f"u{i}@b.test" for i in range(200))], "<start/>", new), new)
    big = alice.post_xml(new, "x" * 210000, both, "<start/>", url=True)
    await alice.fails("policy-violation", "set", big, new)
    await bob.fails("forbidden", "set", prepare(bob, "<start/>", both[::-1], new), new)
    # Nothing of this has left a trace
    assert [r.id for r in await alice.history(topic)] == [first.id]
    # The server can't see how a letter is signed, but clients refuse one that is signed with the key for MLS
    seal, mls_signer = alice.seal, lambda data: bin_(alice.m("sign", data=b64(data))["signature"])
    for cert, signer in ((bin_(alice.cert), mls_signer), (alice.mail_cert, mls_signer)):
        alice.seal = lambda *a: seal(*a, cert=cert, signer=signer)
        await alice.post(topic, "Signed with the wrong key", both)
        try:
            await bob.reads("Signed with the wrong key")
        except (AssertionError, InvalidSignature) as e:
            assert "not a MailCertificate" in str(e) or isinstance(e, InvalidSignature), e
        else:
            raise AssertionError("accepted a wrong signature")
    alice.seal = seal
    # Members whose account has no mail are out at once
    topic, _ = await alice.start("Hi", dave, type("X", (), {"bare": "nobody@b.test"}))
    assert alice.refused == ["nobody@b.test"] and not alice.no_device
    r = await dave.until(lambda r: r.change == "left")
    assert r.author is None and r.members == bare(alice, dave)


async def test_side_letters(who, _):
    all_ = alice, bob, carol = await people(who, "a.test", "b.test", "a.test")
    topic, first = await alice.start("Cabin", bob, carol)
    s = side_id()
    r = await carol.post(topic, "A cake?", bare(carol, bob), "<start/>", s)
    assert r.number == 1 and r.side == s and r.previous is None and r.owner is None and r.members == bare(carol, bob)
    await bob.reads("A cake?")
    r2 = await says(bob, topic, "Yes", (carol, bob), carol, side=s)
    assert r2.number == 2 and r2.previous == r.id
    # Alice, although owner, can't tell that it exists
    for xml, type_ in ((alice.post_xml(topic, "x", bare(alice, bob), "", s), "set"), (f"<history xmlns='{N}' side='{s}'/>", "get"), (f"<positions xmlns='{N}' side='{s}'/>", "get"),
                       (f"<history xmlns='{N}' before='{r2.id}'/>", "get"), (position(1, r, s), "set")):
        a = await alice.fails("item-not-found", type_, xml, topic)
        b = await alice.fails("item-not-found", type_, xml.replace(s, side_id()).replace(r2.id, sha(b"1")).replace(r.id, sha(b"2")), topic)
        assert ET.tostring(a.element) == ET.tostring(b.element)
    m = await says(alice, topic, "Next", all_, bob, carol)
    assert m.number == 2 and m.previous == first.id
    assert all(x.side is None for x in await alice.fetch()) and (topic, s) not in alice.threads
    # Participants are fixed, and have to be members
    await bob.fails("conflict", "set", bob.post_xml(topic, "x", bare(carol, bob, alice), "", s), topic, "members-changed")
    await bob.fails("bad-request", "set", bob.post_xml(topic, "x", bare(carol, bob), "<end/>", s), topic)
    await bob.fails("conflict", "set", bob.post_xml(topic, "x", [bob.bare, "x@a.test"], "<start/>", side_id()), topic, "members-changed")
    await bob.fails("bad-request", "set", bob.post_xml(topic, "x", bare(carol, bob), "<start/>", side_id()), topic)
    # Receipts stay among them
    await bob.iq("set", position(1, r, s), topic)
    await carol.wait(lambda m: m.find(T + "positions") is not None and m.find(T + "positions").get("side") == s, "receipt")
    # When Bob leaves, both threads show it
    await bob.leave(topic)
    r = await carol.until(lambda r: r.side == s and r.change == "left")
    assert r.members == [carol.bare] and r.author == bob.bare
    await carol.fails("not-allowed", "set", carol.post_xml(topic, "x", [carol.bare], "", s), topic)
    await asyncio.sleep(0.5)
    assert not [m for m in alice.inbox if (p := m.find(T + "positions")) is not None and p.get("side")]
    await alice.fetch()
    assert not [k for k in alice.threads if k[1]]


async def test_adding(who, _):
    all_ = alice, bob, carol, erin, frank, dave = await people(who, "a.test", "b.test", "a.test", "b.test", "c.test", "a.test")
    old = alice, bob, carol
    topic, first = await alice.start("One", bob, carol)
    await says(carol, topic, "Two", old, bob)
    # Bob adds Erin with all letters
    now = [*old, erin]
    r = await says(bob, topic, "Welcome", now, erin, change=f"<add jid='{erin.bare}' history='all'/>")
    assert r.number == 3 and not r.since
    h = await erin.history(topic, f"before='{r.id}'")
    assert [x.number for x in h] == [2, 1] and not any(x.text for x in h)
    for n in (1, 2):  # the topic delivers them by itself, but Erin has no key
        x = await erin.until(lambda x: x.number == n and x.side is None, known=True)
        assert x.data_el is not None and x.text is None
    await bob.fetch()
    await bob.hand_over(topic, [x for x in bob.threads[topic, None][::-1] if x.number < 3], erin)
    assert (await erin.reads("One")).number == 1 and (await erin.reads("Two")).number == 2
    assert [x.text for x in await erin.history(topic)] == ["Welcome", "Two", "One"]
    # Carol adds Frank without
    now = [*now, frank]
    f = await says(carol, topic, "Frank, hi", now, frank, erin, change=f"<add jid='{frank.bare}' history='none'/>")
    assert f.number == 1 and f.part != first.part and f.previous == r.id and f.since == {frank.bare: f.part}
    # He can't learn how many letters there are
    assert [x.id for x in await frank.history(topic)] == [f.id]
    unknown = sha(b"nothing")
    for id_ in (first.id, r.id):
        for xml, type_ in ((f"<history xmlns='{N}' before='%s'/>", "get"),):
            a, b = await frank.fails("item-not-found", type_, xml % id_, topic), await frank.fails("item-not-found", type_, xml % unknown, topic)
            assert ET.tostring(a.element) == ET.tostring(b.element)
    # Receipts from epochs before his access are left out
    early = position(1, first)
    await bob.iq("set", early, topic)
    assert len((await frank.iq("get", f"<positions xmlns='{N}'/>", topic))[0]) == 0
    p = (await alice.iq("get", f"<positions xmlns='{N}'/>", topic))[0]
    assert (p[0].get("version"), p[0].get("epoch"), p[0].text) == sent(early)
    late = position(2, f)
    await bob.iq("set", late, topic)
    p = (await frank.iq("get", f"<positions xmlns='{N}'/>", topic))[0]
    assert len(p) == 1 and p[0].text == sent(late)[2]
    # Whom Frank adds can read as much as he can
    now = [*now, dave]
    r = await says(frank, topic, "Dave too", now, dave, change=f"<add jid='{dave.bare}' history='all'/>")
    assert r.since == {frank.bare: f.part, dave.bare: f.part} and r.number == 2
    await frank.fetch()
    await frank.hand_over(topic, [x for x in frank.threads[topic, None] if x.id == f.id], dave)
    await dave.reads("Frank, hi")
    assert [x.id for x in await dave.history(topic)] == [r.id, f.id]
    # A new epoch for each addition, so no key opens letters from before and after it
    assert len({x.epoch for x in (first, r, f)}) == 3


async def test_members_leave(who, _):
    all_ = alice, bob, carol, dave = await people(who, "a.test", "b.test", "c.test", "a.test")
    topic, _ = await alice.start("Hello", bob, carol, dave)
    s = side_id()
    await dave.post(topic, "Psst", bare(dave, carol), "<start/>", s)
    await carol.reads("Psst")
    # Removing
    r = await says(alice, topic, "Bye Dave", all_[:3], bob, change=f"<remove jid='{dave.bare}'/>")
    d = await dave.until(lambda x: x.change == "remove")
    assert d.id == r.id and not d.group and d.data_el is None and r.members == bare(alice, bob, carol)
    assert (await carol.until(lambda x: x.side == s and x.change == "left")).members == [carol.bare]
    await dave.fails("item-not-found", "get", f"<history xmlns='{N}'/>", topic)
    # Handing over, and the order of succession
    r = await says(alice, topic, "Yours", all_[:3], carol, change=f"<owner jid='{carol.bare}'/>")
    assert r.owner == carol.bare and r.members == bare(alice, bob, carol)
    tablet = await who("carol", "c.test", "tablet").setup(False)
    await carol.leave(topic)
    r = await bob.until(lambda x: x.change == "left")
    assert r.owner == alice.bare and r.author == carol.bare and r.members == bare(alice, bob)
    assert (await tablet.until(lambda x: x.change == "left" and x.side is None)).id == r.id
    # Whoever returns is last
    r = await says(alice, topic, "Carol is back", (alice, bob, carol), carol, change=f"<add jid='{carol.bare}' history='none'/>")
    assert r.members == bare(alice, bob, carol)
    # Blocking: the topic gets no KeyPackages, and nothing arrives
    await bob.leave(topic, " block='true'")
    await alice.until(lambda x: x.change == "left" and x.author == bob.bare)
    back = lambda t: says(alice, topic, t, (alice, carol, bob), carol, change=f"<add jid='{bob.bare}' history='none'/>")
    await back("Bob again")
    assert alice.refused == [bob.bare]
    r = await carol.until(lambda x: x.change == "left" and x.author is None and x.side is None, known=True)
    assert r.author is None and bob.bare not in r.members
    await bob.fetch()
    assert not [x for t in bob.threads.values() for x in t if x.text == "Bob again"]
    await bob.leave(topic, " block='false'")
    await back("Bob at last")
    assert not alice.refused
    await bob.reads("Bob at last")
    # When all are gone, the topic is deleted, and its address isn't used again
    for x in (alice, carol, bob):
        await x.leave(topic)
    for _ in range(50):
        try:
            await bob.iq("get", f"<history xmlns='{N}'/>", topic)
        except Error as e:
            assert e.condition == "item-not-found"
            break
        await asyncio.sleep(0.1)
    await alice.fails("conflict", "set", alice.post_xml(topic, "x", [alice.bare], "<start/>"), topic, "address-taken")


async def test_receipts(who, _):
    alice, bob = await people(who, "a.test", "b.test")
    topic, first = await alice.start("Hello", bob)
    r = await bob.reads("Hello")
    laptop = await who("alice", "a.test", "laptop").setup(False)
    one = position(1, r)
    await bob.iq("set", one, topic)
    # Everybody gets it, also the one who has reported
    for x in (alice, laptop, bob):
        p = await positions_of(x, bob, lambda p: p.get("version") == "1")
        assert p.get("group-id") == r.gid and (p.get("version"), p.get("epoch"), p.text) == sent(one)
        assert p.get("read") is None
    # The next version has to be one higher. Otherwise the stored one comes back.
    for version in (1, 3):
        e = await bob.fails("conflict", "set", position(version, r), topic, "position")
        assert e.element.find(f".//{T}position").text == sent(one)[2]
    two = position(2, r)
    await bob.iq("set", two, topic)
    assert (await alice.iq("get", f"<positions xmlns='{N}'/>", topic))[0][0].text == sent(two)[2]
    for bad in (f"<position xmlns='{N}' read='{r.id}'/>", position(3, r).replace("</position>", "AAAA</position>")):
        await bob.fails("bad-request", "set", bad, topic)


async def test_delivery(who, _):
    """The own server reports what a device has confirmed"""
    alice, bob, carol = await people(who, "a.test", "b.test", "a.test")
    topic, first = await alice.start("Hello", bob)
    await asyncio.sleep(1.5)  # times are whole seconds
    late = await who("bob", "b.test", "late").setup(False)
    await late.fetch()
    await confirm(late)
    # A device that was added later doesn't count
    await asyncio.sleep(0.5)
    assert await stored(alice, topic, bob) is None
    await bob.reads("Hello")
    await confirm(bob)
    p = await positions_of(alice, bob, lambda p: p.get("delivered"))
    assert p.get("delivered") == first.id and p.get("version") is None and p.get("undelivered") is None
    # A receipt of the client leaves it, and the next letter moves it on
    await bob.iq("set", position(1, first), topic)
    assert (await stored(alice, topic, bob)).get("delivered") == first.id
    second = await says(alice, topic, "Again", (alice, bob), bob)
    await confirm(bob)
    await positions_of(alice, bob, lambda p: p.get("delivered") == second.id)
    # Not for one's own letters
    await alice.fetch()
    await confirm(alice)
    await asyncio.sleep(0.5)
    assert await stored(bob, topic, alice) is None
    # No client can say it
    await bob.fails("forbidden", "set", f"<delivered xmlns='{N}' entry='{second.id}'/>", topic)
    # Nothing is reported for a topic that is held back, until it is released
    other, start = await carol.start("Buy this", bob)
    await bob.reads("Buy this")
    await confirm(bob, f"<hold topic='{other}'/>")
    await asyncio.sleep(0.5)
    assert await stored(carol, other, bob) is None
    await confirm(bob, f"<release topic='{other}'/>")
    await positions_of(carol, bob, lambda p: p.get("delivered") == start.id)


async def test_late_undelivered(who, _):
    """A letter that the own server doesn't accept is named until a client has got it"""
    alice, bob = await people(who, "a.test", "c.test")
    topic, first = await alice.start("Hello", bob)
    await bob.reads("Hello")
    raw = secrets.token_bytes(11_800_000)  # c.test takes less than the service
    big = await alice.post(topic, "Big", bare(alice, bob), files=f"<file size='{len(raw)}' sha256='{sha(raw)}' url='{harness.upload.put(raw)}'/>")
    p = await positions_of(alice, bob, lambda p: p.get("undelivered"))
    assert p.get("undelivered") == big.id
    # What follows arrives, and the letter stays named
    third = await says(alice, topic, "Small", (alice, bob), bob)
    await confirm(bob)
    p = await positions_of(alice, bob, lambda p: p.get("delivered") == third.id)
    assert p.get("undelivered") == big.id
    await bob.iq("set", position(1, third), topic)
    assert (await stored(alice, topic, bob)).get("undelivered") == big.id
    # Bob's client gets it from the topic and says so
    assert big.id in [x.id for x in await bob.history(topic)]
    await bob.iq("set", f"<obtained xmlns='{N}' entry='{big.id}'/>", topic)
    p = await positions_of(alice, bob, lambda p: not p.get("undelivered"))
    assert p.get("delivered") == third.id
    await bob.fails("item-not-found", "set", f"<obtained xmlns='{N}' entry='{sha(b'x')}'/>", topic)


async def test_asking(who, _):
    """A member asks the others for letters"""
    all_ = alice, bob, carol = await people(who, "a.test", "b.test", "a.test")
    frank = await who("frank", "a.test").setup()
    topic, first = await alice.start("One", bob, carol)
    second = await says(alice, topic, "Two", all_, bob, carol)
    s = side_id()
    side = await alice.post(topic, "Side", bare(alice, bob), "<start/>", s)
    r = await says(alice, topic, "Frank", (*all_, frank), frank, change=f"<add jid='{frank.bare}' history='none'/>")
    phone2 = await who("alice", "a.test", "laptop").setup(False)
    ask = lambda *ids, attr="": f"<wanted xmlns='{N}'{attr}>{''.join(f"<missing entry='{i}'/>" for i in ids)}</wanted>"
    asked = lambda m: m.find(T + "wanted")

    async def hears(client):
        w = asked(await client.wait(lambda m: asked(m) is not None, "request for letters"))
        return w.get("jid"), w.get("side"), [m.get("entry") for m in w]
    assert len(await bob.iq("set", ask(first.id, r.id), topic)) == 0
    for x in (alice, phone2, carol):
        assert await hears(x) == (bob.bare, None, [first.id, r.id])
    assert await hears(frank) == (bob.bare, None, [r.id])  # knows nothing of the first
    # Only once a day for each entry and member
    await bob.iq("set", ask(first.id), topic)
    await bob.iq("set", ask(first.id, second.id), topic)
    assert await hears(alice) == (bob.bare, None, [second.id])
    await carol.iq("set", ask(first.id), topic)
    assert await hears(alice) == (carol.bare, None, [first.id])
    # In a side thread, only its participants
    await bob.iq("set", ask(side.id, attr=f" side='{s}'"), topic)
    assert await hears(alice) == (bob.bare, s, [side.id])
    # What a member isn't entitled to, or what doesn't exist, spoils the whole request
    for x, xml in ((frank, ask(r.id, first.id)), (carol, ask(side.id)), (carol, ask(side.id, attr=f" side='{s}'")), (bob, ask(sha(b"x")))):
        await x.fails("item-not-found", "set", xml, topic)
    outsider = await who("dave", "a.test").setup()
    await outsider.fails("item-not-found", "set", ask(first.id), topic)
    await bob.fails("bad-request", "set", ask(), topic)
    await bob.fails("bad-request", "set", ask(*[first.id] * 101), topic)
    await bob.iq("get", f"<history xmlns='{N}'/>", topic)
    await asyncio.sleep(0.5)
    left = {x.bare: [ET.tostring(m) for m in x.inbox if asked(m) is not None and asked(m).get("jid") != bob.bare] for x in (alice, frank, bob)}
    assert not left[alice.bare] and not left[frank.bare] and len(left[bob.bare]) == 1, left  # Bob has heard Carol


async def test_devices(who, _):
    """Devices that come and go"""
    alice, bob, carol = all_ = await people(who, "a.test", "b.test", "a.test")
    topic, _ = await alice.start("One", bob, carol)
    s = side_id()
    await alice.post(topic, "Side", bare(alice, bob), "<start/>", s)
    await bob.reads("One"), await bob.reads("Side")
    # A new device reads everything with the stored topic keys, although it is in no group
    laptop = await who("bob", "b.test", "laptop").setup(False)
    assert (await laptop.reads("One")).number == 1 and (await laptop.reads("Side")).side == s
    assert laptop.epoch(topic) is None
    # The next letter adds it, even if the author thinks that nothing has changed
    r = await says(alice, topic, "Two", all_, bob, carol, laptop, at_once=True)
    assert alice.repeated == "proposals-pending" and r.epoch == 2 and laptop.epoch(topic) == 2
    assert (await says(laptop, topic, "Three", all_, bob, alice, at_once=True)).epoch == 2 and laptop.repeated is None
    # In the side thread, it joins by itself. The others learn of this with the next entry.
    r = await laptop.post(topic, "Four", bare(alice, bob), side=s)
    x = await bob.until(lambda x: x.id == r.id)
    assert r.epoch == 2 and [c.tag for c in x.group] in ([TM + "commit"], [T + "commit-file"]) and x.text == "Four"
    # A device is removed. It can't read what comes afterwards.
    await bob.iq("set", f"<remove-device xmlns='{M}' device='{laptop.id}'/>")
    await asyncio.sleep(0.3)
    r = await says(alice, topic, "Five", all_, bob, carol, at_once=True)
    assert r.epoch == 3 and len(alice.m("members", conv=topic)["list"]) == 3
    box = (await laptop.iq("get", f"<mailbox xmlns='{N}'/>"))[0]
    await laptop.follow(topic, None, r.gid, next(x for e in box if e.tag == T + "entry" and (x := Record(e)).id == r.id).group)
    assert (r.gid, 3) not in laptop.keys and laptop.epoch(topic) is None
    # What it wrote before remains valid
    assert "Three" in [x.text for x in await bob.history(topic)]
    # Somebody without any device gets the letters, but can't read them
    dave = await who("dave", "b.test").setup(packages=0)
    everybody = *all_, dave
    r = await says(alice, topic, "Six", everybody, bob, change=f"<add jid='{dave.bare}' history='none'/>")
    assert alice.no_device == [dave.bare] and not alice.refused
    x = await dave.until(lambda x: x.id == r.id)
    assert x.text is None
    # Nothing is pending because of him, until he publishes KeyPackages
    await says(alice, topic, "Seven", everybody, bob, at_once=True)
    assert alice.repeated is None
    await dave.publish(5)
    await asyncio.sleep(0.5)
    await says(alice, topic, "Eight", everybody, dave, at_once=True)
    assert alice.repeated == "proposals-pending"
    # The key of what came before is handed over
    await alice.hand_over(topic, [r], dave)
    assert (await dave.reads("Six")).id == r.id


async def test_new_identity(who, _):
    """An account starts over with a new identity key while its old devices are still in the groups"""
    alice, bob = await people(who, "a.test", "b.test")
    laptop, tablet = [await who("bob", "b.test", x).setup(False) for x in ("laptop", "tablet")]
    carol = await who("carol", "a.test").setup()
    all_, s, quiet = (alice, bob, carol), side_id(), side_id()
    topic, _ = await alice.start("One", bob, carol)
    for x, text in ((s, "Side"), (quiet, "Quiet")):
        await alice.post(topic, text, bare(*all_), "<start/>", x)
        await bob.reads(text)
    size = lambda x, conv: len(x.m("members", conv=conv)["list"])
    assert size(alice, topic) == 5
    new = await who("bob", "b.test", "new").setup(False, reset=True)
    assert (await new.reads("Quiet")).side == quiet
    # The new device joins by itself, in the main thread and in a side thread, and its letter removes the old ones
    for side in (None, s):
        conv, old = new.address(topic, side), alice.epoch(alice.address(topic, side))
        await new.join(topic, side)
        assert size(new, conv) == 6 and new.epoch(conv) == old + 1
        # Nobody can write as long as they are there
        prepared = "", bin_(new.m("export", conv=conv, label=LABEL, context="", length=32)["secret"]), new.group_id(conv), old + 1
        await new.fails("conflict", "set", new.post_xml(topic, "x", bare(*all_), side=side, prepared=prepared), topic, "proposals-pending")
        text = f"Back in {side}"
        r = await new.post(topic, text, bare(*all_), side=side)
        assert r.epoch == old + 2 and r.identity == new.pub and size(new, conv) == 3
        for x in (alice, carol):
            y = await x.reads(text)
            assert y.id == r.id and x.epoch(conv) == r.epoch and size(x, conv) == 3
        assert [len(commit_of(c).findall(TM + "proposal")) for c in y.group] == [3, 3]
        assert (await says(alice, topic, text + "!", all_, new, carol, side=side)).epoch == r.epoch
    # It joins, but somebody else writes next
    conv = new.address(topic, quiet)
    await new.join(topic, quiet)
    state = (await new.iq("get", f"<state xmlns='{M}'/>", conv))[0]
    assert len(state.find(TM + "proposals")) == 3
    r = await says(carol, topic, "Welcome back", all_, alice, new, side=quiet)
    assert r.epoch == 3 and size(alice, conv) == size(new, conv) == 3
    # Once more, and this time nobody joins. The next letter exchanges the devices.
    newer = await who("bob", "b.test", "newer").setup(False, reset=True)
    await asyncio.sleep(0.3)
    r = await says(alice, topic, "And again", all_, carol, newer)
    assert size(alice, topic) == 3 and newer.epoch(topic) == r.epoch


async def test_groups(who, _):
    """What the Delivery Service accepts and refuses"""
    alice, bob, carol = all_ = await people(who, "a.test", "b.test", "a.test")
    frank = await who("frank", "a.test").setup()
    new = "bcdefghijk0123456789@mail.a.test"
    both, three = bare(alice, bob), bare(*all_)
    # Preparing again needs no other KeyPackages, unless a letter with them was refused
    prepared = await alice.prepare(new, "<start/>", None, both)
    count = await bob.publish(1)
    alice.undo(new, None, prepared)
    prepared = await alice.prepare(new, "<start/>", None, both)
    assert await bob.publish(1) == count + 1
    # A letter that is too large leaves nothing behind
    xml = alice.post_xml(new, "x" * 210000, both, "<start/>", prepared=prepared, url=True)
    await alice.fails("policy-violation", "set", xml, new)
    await alice.fails("item-not-found", "get", f"<history xmlns='{N}'/>", new)
    await alice.fails("conflict", "set", alice.post_xml(new, "x", both, "<start/>", prepared=prepared), new, "proposals-pending")
    alice.undo(new, None, prepared)
    prepared = await alice.prepare(new, "<start/>", None, both)
    assert await bob.publish(1) == count + 1
    alice.undo(new, None, prepared)
    new = "cdefghijkl0123456789@mail.a.test"
    # A letter without preparation, for somebody else, or without the commit
    await alice.fails("conflict", "set", alice.post_xml(new, "x", both, "<start/>"), new, "proposals-pending")
    prepared = await alice.prepare(new, "<start/>", None, both)
    await alice.fails("conflict", "set", alice.post_xml(new, "x", three, "<start/>", prepared=prepared), new, "proposals-pending")
    alone = prepared[0].split("<commit ")[0], *prepared[1:3], 0
    await alice.fails("conflict", "set", alice.post_xml(new, "x", both, "<start/>", prepared=alone), new, "proposals-pending")
    alice.undo(new, None, prepared)
    prepared = await alice.prepare(new, "<start/>", None, both)
    r = Record((await alice.iq("set", alice.post_xml(new, "One", both, "<start/>", prepared=prepared), new))[0][0])
    await alice.accepted(new, None, prepared)
    assert r.epoch == 1 and (await bob.reads("One")).id == r.id
    # Only members see the group, and only a device that joins by itself commits without a letter
    await carol.fails("item-not-found", "get", f"<state xmlns='{M}'/>", new)
    await bob.fails("item-not-found", "get", f"<state xmlns='{M}'/>", new + "/0123456789abcdef")
    await bob.fails("feature-not-implemented", "set", f"<reset xmlns='{M}' group-id='{r.gid}'/>", new)
    commit, key, epoch = bob.commit(new, 1)
    await bob.fails("not-allowed", "set", commit, new)
    # A commit of nothing but new keys is fine with a letter
    post = lambda x, text, to, mls, epoch, change="": x.post_xml(new, text, to, change, prepared=(mls, key, r.gid, epoch))
    await bob.fails("conflict", "set", post(bob, "Two", both, commit, 1), new, "stale-epoch")
    await bob.fails("conflict", "set", post(bob, "Two", both, commit.replace("epoch='1'", "epoch='0'"), 2), new, "stale-epoch")
    broken = re.sub("<handshake>.*</handshake>", "<handshake>AAAA</handshake>", commit)
    await bob.fails("bad-request", "set", post(bob, "Two", both, broken, 2), new, "invalid-commit")
    two = Record((await bob.iq("set", post(bob, "Two", both, commit, epoch), new))[0][0])
    await bob.accepted(new, None, (commit,))
    assert two.epoch == 2
    # Alice hasn't seen it yet. Her letter is refused, and goes out with the next attempt.
    x = await alice.post(new, "Three", both, at_once=True)
    assert alice.repeated == "stale-epoch" and x.epoch == 2 and x.number == 3
    # The reply is lost, and others go on. The same request still gets the original reply.
    commit, key, epoch = bob.commit(new, 2)
    xml = post(bob, "Lost", both, commit, epoch)
    lost = Record((await bob.iq("set", xml, new))[0][0])
    await alice.reads("Lost")
    commit, key, epoch = alice.commit(new, 3)
    later = Record((await alice.iq("set", post(alice, "Later", both, commit, epoch), new))[0][0])
    await alice.accepted(new, None, (commit,))
    assert Record((await bob.iq("set", xml, new))[0][0]).id == lost.id and later.previous == lost.id
    await bob.accepted(new, None, (commit,))
    await bob.reads("Later")
    # The proposals that Alice gets are not pending for Bob
    add = f"<add jid='{carol.bare}' history='none'/>"
    prepared = await alice.prepare(new, add)
    await says(bob, new, "Four", (alice, bob), at_once=True)
    assert bob.repeated is None
    x = Record((await alice.iq("set", alice.post_xml(new, "Five", three, add, prepared=prepared), new))[0][0])
    await alice.accepted(new, None, prepared)
    assert (await carol.reads("Five")).id == x.id and x.epoch == 5
    # A commit that adds somebody who isn't a recipient
    prepared = await alice.prepare(new, f"<add jid='{frank.bare}' history='none'/>")
    await alice.fails("conflict", "set", alice.post_xml(new, "x", three, prepared=prepared), new, "proposals-pending")
    alice.undo(new, None, prepared)
    # Side threads have a group of their own, which others can't see
    s = side_id()
    x = await alice.post(new, "Side", bare(alice, carol), "<start/>", s)
    assert x.gid != r.gid and x.epoch == 1 and (await carol.reads("Side")).side == s
    await bob.fails("item-not-found", "get", f"<state xmlns='{M}'/>", f"{new}/{s}")
    # A device that has lost its state joins again
    carol.m("forget", conv=new)
    await says(carol, new, "Six", all_, alice, bob)


async def test_large_groups(who, _):
    """Many devices: the proposals, the Welcome and the commit go by HTTP"""
    alice, bob, carol, dave = all_ = await people(who, "a.test", "b.test", "a.test", "b.test")
    small, _ = await alice.start("Few", bob, carol, dave)
    more = [await Mail(x.bare, f"r{i}").setup(False, 3) for i in range(19) for x in all_]
    topic, r = await alice.start("Hello", bob, carol, dave)
    assert len(alice.m("members", conv=topic)["list"]) == 80
    for x in (bob, more[0], more[1], more[75]):
        assert (await x.reads("Hello")).id == r.id and x.epoch(topic) == 1
    await says(more[3], topic, "Hi", all_, alice, bob, more[20])
    # All of them are added to a running topic, so the entry contains the proposals
    await says(alice, small, "Many", all_, more[0], more[1], more[75])
    commit, welcome = (await bob.reads("Many")).group
    assert commit.tag == T + "commit-file" and welcome.tag == TM + "welcome"
    assert bob.epoch(small) == more[75].epoch(small) == 2


async def test_late_lost_letters(who, _):
    """The service was restored from an older backup and lacks letters"""
    alice, bob, carol = all_ = await people(who, "a.test", "b.test", "a.test")
    topic, first = await alice.start("One", bob)
    two = await says(bob, topic, "Two", (alice, bob), alice)
    three = await says(alice, topic, "Three", (alice, bob), bob)
    for x in (first, two):
        await alice.iq("set", f"<lose xmlns='urn:test:mail' entry='{topic.split('@')[0]}/{bin_(x.id).hex()}'/>", "mail.a.test")
    assert [x.text for x in await bob.history(topic)] == ["Three"]
    await says(alice, topic, "Welcome", all_, carol, bob, change=f"<add jid='{carol.bare}' history='all'/>")
    assert [m.get("entry") for m in alice.posted.find(T + "history-missing")] == [two.id, first.id]
    await alice.hand_over(topic, [first, two, three], carol)
    await carol.reads("Three")
    # Carol's request says that the letter itself is missing
    await carol.iq("set", f"<wanted xmlns='{N}'><missing entry='{two.id}'/><missing entry='{three.id}'/></wanted>", topic)
    w = (await bob.wait(lambda m: m.find(T + "wanted") is not None, "request")).find(T + "wanted")
    assert [(m.get("entry"), m.get("letter")) for m in w] == [(two.id, "missing"), (three.id, None)]
    supply = lambda *e: f"<supply xmlns='{N}'>{''.join(e)}</supply>"
    await bob.start("Other", carol, service="mail.b.test")
    await alice.fails("not-acceptable", "set", supply((await carol.reads("Other")).xml()), topic)
    one, two_ = bob.threads[topic, None][:2]
    await bob.iq("set", supply(two_.xml(), one.xml()), topic)
    assert (await carol.reads("Two")).id == two.id and (await carol.reads("One")).id == first.id
    assert [x.text for x in await carol.history(topic)] == ["Welcome", "Three", "Two", "One"]


async def test_late_quiet(who, _):
    """A topic that is quiet for long has no MLS group any more, but goes on"""
    alice, bob = both = await people(who, "b.test", "a.test")
    topic, first = await alice.start("One", bob, service="mail.b.test")
    await bob.reads("One")
    # Its end ends the group, too
    await says(alice, topic, "Done", both, bob, change="<end/>")
    await asyncio.sleep(2.2)
    await alice.run_tasks("mail.b.test")
    await bob.fails("item-not-found", "get", f"<state xmlns='{M}'/>", topic)
    r = await says(bob, topic, "Again", both, alice, change="<reopen/>")
    assert r.gid != first.gid and r.epoch == 1 and r.number == 3
    assert alice.group_id(topic) == r.gid


async def test_late_deleted(who, _):
    """A deleted topic stays deleted, and nobody can take its address"""
    alice, bob, carol = all_ = await people(who, "c.test", "c.test", "c.test")
    topic, first = await alice.start("One", bob, service="mail.xmpp.c.test")
    s = side_id()
    await alice.post(topic, "Side", bare(alice, bob), "<start/>", s)
    r = await says(bob, topic, "Two", all_, alice, carol, change=f"<add jid='{carol.bare}' history='all'/>")
    await bob.fetch()
    await bob.hand_over(topic, [bob.threads[topic, None][0]], carol)
    assert (await carol.reads("One")).id == first.id
    await become_unknown(topic, alice)
    await alice.fails("item-not-found", "set", alice.post_xml(topic, "x", r.members), topic)
    await alice.fails("item-not-found", "set", alice.prepare_xml(topic), topic)
    for xml in (alice.post_xml(topic, "x", r.members, "<start/>"), alice.prepare_xml(topic, "<start/>", None, r.members)):
        await alice.fails("conflict", "set", xml, topic, "address-taken")
    topic, r = await alice.start("Three", bob, carol, service="mail.xmpp.c.test")
    await carol.reads("Three")


async def test_late_signing_keys(who, _):
    """A new key of the service. Records under the earlier one can still be checked."""
    alice, bob = await people(who, "b.test", "b.test")
    _, first = await alice.start("One", bob, service="mail.b.test")
    old = (await alice.service_keys("mail.b.test"))[0].get("id")
    await asyncio.sleep(2.2)
    await alice.run_tasks("mail.b.test")
    await alice.start("Two", bob, service="mail.b.test")
    k = await alice.service_keys("mail.b.test")
    assert k[1].get("id") == old and k[0].get("until") is None and k[1].get("until")
    Mail.services.clear()
    await bob.reads("One"), await bob.reads("Two")


# Files

async def test_files(who, _):
    alice, bob, carol = await people(who, "a.test", "b.test", "c.test")
    up = harness.upload
    raw = secrets.token_bytes(11_000_000)  # more than Prosody's own limit for HTTP clients
    el = lambda url, data=raw, size=None: f"<file size='{size or len(data)}' sha256='{sha(data)}' url='{url}'/>"
    topic, first = await alice.start("With a file", bob, carol, files=el(up.put(raw)))
    f = first.doc.find(T + "file")
    assert f.get("size") == str(len(raw)) and f.get("sha256") == sha(raw)
    asked = len(up.asked)
    for x, host in ((bob, "b.test"), (carol, "c.test"), (alice, "a.test")):
        r = await x.reads("With a file", 40)
        url = r.files[0].get("url")
        assert url.startswith(f"https://{host}:5281/mail/")
        assert await asyncio.to_thread(download, url, harness.certs) == raw
    assert len(up.asked) == asked, "own servers must not download from the sender's address"
    # Addresses can't be guessed
    for bad in (url[:-1], url.rsplit("/", 1)[0], url.rsplit("/", 1)[0] + "/x"):
        try:
            await asyncio.to_thread(download, bad, harness.certs)
            raise AssertionError(bad)
        except urllib.error.HTTPError as e:
            assert e.code == 404
    # What can't or must not be fetched
    small, both = b"small", bare(alice, bob, carol)
    post = lambda files: alice.post_xml(topic, "x", both, files=files)
    await alice.fails("not-acceptable", "set", post(el(up.put(b"other"), small)), topic)
    await alice.fails("remote-server-timeout", "set", post(el(up.put(small + b"longer"), small)), topic)
    for url in (up.put(small, 404), up.put(b"", 302, "Location: https://upload.a.test:5443/x\r\n"), up.put(small).replace("upload.", "inside."), up.put(small).replace("upload.a.test", "127.0.0.1"),
                "https://mail.a.test:5281/mail-topics/" + "0" * 64 + "/x"):
        await alice.fails("remote-server-timeout", "set", post(el(url, small)), topic)
    await alice.fails("not-acceptable", "set", post(el(up.put(small).replace("https", "http"), small)), topic)
    await alice.fails("policy-violation", "set", post(el(up.put(small), small, 13_000_000)), topic)
    # A letter that goes by HTTP both ways
    text = "long " * 20000
    await says(alice, topic, text, (alice, bob, carol), bob, url=True)
    assert bob.last(topic).data_el.get("url")
    h = await bob.history(topic, "max='1'")
    assert h[0].text == text and h[0].data_el.get("url").startswith("https://mail.a.test:5281/mail-topics/")


# The mailbox and the backup

async def test_late_backup(who, _):
    alice, bob = await people(who, "a.test", "b.test")
    topic, first = await alice.start("One", bob)
    await bob.reads("One")
    r2 = await says(alice, topic, "Two", (alice, bob))
    laptop = await who("bob", "b.test", "laptop").setup(False)
    # Nobody has downloaded the second letter, as only 'after' tells that something was stored
    await asyncio.sleep(2.2)
    await bob.run_tasks("b.test")
    await laptop.fetch()
    assert [r.text for r in laptop.threads[topic, None]] == ["One", "Two"], "letters that no device has are kept"
    await bob.fetch(), await bob.fetch()
    await bob.run_tasks("b.test")
    new = await who("bob", "b.test", "tablet").setup(False)
    assert not await new.fetch()
    b = (await bob.iq("get", f"<mailbox xmlns='{N}' after='1'/>"))[0]
    assert b.get("gap") == "true" and b.get("complete") == "true"
    b = (await bob.iq("get", f"<mailbox xmlns='{N}' after='{bob.cursor}'/>"))[0]
    assert b.get("gap") is None
    b = (await bob.iq("get", f"<mailbox xmlns='{N}' after='999999'/>"))[0]
    assert b.get("gap") == "true"

    # The backup asks for what is missing
    r3 = await says(alice, topic, "Three", (alice, bob), bob)
    k = (await bob.topic(topic, "keep='yes'"))[0]
    assert [m.get("entry") for m in k.findall(T + "missing")] == [r2.id] and not k.findall(T + "missing-key") and 0 < int(k.get("backup-used")) < 5000
    mine = bob.threads[topic, None]
    store = lambda *e, t=topic: f"<store xmlns='{N}' topic='{t}'>{''.join(e)}</store>"
    key = lambda r: bob.key_xml(topic, None, r.gid, r.epoch, bob.keys[r.gid, r.epoch], f" mail-key='{bob.mail_keys[bob.bare][0]}'")
    await bob.fails("not-allowed", "set", store(mine[1].xml(key(mine[1])), t="x@mail.a.test"))
    await bob.fails("bad-request", "set", store(mine[1].xml(key(mine[1]).replace("epoch='1'", "epoch='2'"))))
    await bob.iq("set", store(mine[1].xml(key(mine[1])), mine[0].xml()))
    k = (await bob.topic(topic, "keep='yes'"))[0]
    assert len(k) == 0
    used = int(k.get("backup-used"))
    # A letter whose key nobody has stored is no backup
    bob.stores_keys = False
    keyless, r = await alice.start("Keyless", bob)
    await bob.reads("Keyless")
    k = (await bob.topic(keyless, "keep='yes'"))[0]
    assert [(m.tag, m.get("group-id"), m.get("epoch")) for m in k] == [(T + "missing-key", r.gid, "1")]
    bob.stores_keys = True
    await bob.store_key(keyless, None, r.gid, 1, bob.keys[r.gid, 1])
    assert len((await bob.topic(keyless, "keep='yes'"))[0]) == 0
    await bob.topic(keyless, "keep='no'")
    await says(alice, topic, "Four", (alice, bob), bob)
    s = (await bob.iq("get", f"<storage xmlns='{N}'/>"))[0]
    assert int(s.get("backup-used")) > used and s.get("backup-limit") == "60000"
    await bob.fetch()
    await asyncio.sleep(2.2)
    await bob.run_tasks("b.test")
    phone = await who("bob", "b.test", "new-phone").setup(False)
    await phone.fetch()
    everything = [*phone.threads[topic, None], *phone.entries.get((topic, None), [])]
    assert sorted(r.text for r in everything) == ["Four", "One", "Three", "Two"]
    assert [t.get("keep") for t in phone.items if t.tag == T + "topic" and t.get("jid") == topic] == ["yes"]

    # What doesn't fit any more
    await says(alice, topic, "x" * 50000, (alice, bob), bob, url=True)
    await bob.fetch()
    assert [t.get("keep") for t in bob.items if t.tag == T + "topic"][-1] == "partial"
    e = await bob.fails("resource-constraint", "set", f"<topic xmlns='{N}' jid='{topic}' keep='yes'/>", app="backup-full")
    f = e.element.find(T + "backup-full")
    assert f.get("limit") == "60000" and int(f.get("needed")) > 50000 and 0 < int(f.get("used")) < 20000
    await says(alice, topic, "Small", (alice, bob), bob)
    await bob.fetch()
    await asyncio.sleep(2.2)
    await bob.run_tasks("b.test")
    phone = await who("bob", "b.test", "newer-phone").setup(False)
    texts = [r.text for r in await phone.fetch()]
    assert "Small" in texts and "One" in texts and "x" * 50000 not in texts
    # Without a backup, the usual time applies again
    await bob.topic(topic, "keep='no'")
    assert (await bob.iq("get", f"<storage xmlns='{N}'/>"))[0].get("backup-used") == "0"
    await bob.fetch()
    await bob.run_tasks("b.test")
    assert not await (await who("bob", "b.test", "last-phone").setup(False)).fetch()


async def test_settings(who, _):
    alice, bob = await people(who, "a.test", "b.test")
    laptop = await who("bob", "b.test", "laptop").setup(False)
    topic, first = await alice.start("One", bob)
    await bob.reads("One")
    await bob.topic(topic, "muted='true'")
    await bob.topic(topic, "accepted='true'", f"<read entry='{first.id}'/>")
    await laptop.wait(lambda m: m.find(T + "new") is not None, "announcement")
    await laptop.fetch()
    t = [i for i in laptop.items if i.tag == T + "topic"]
    assert len(t) == 1 and t[0].attrib == {"jid": topic, "muted": "true", "accepted": "true"} and t[0][0].get("entry") == first.id
    await bob.fails("bad-request", "set", f"<topic xmlns='{N}' jid='{topic}' keep='partial'/>")
    await bob.fails("bad-request", "set", f"<topic xmlns='{N}' jid='{topic}' muted='perhaps'/>")


async def test_pages(who, _):
    alice, bob = await people(who, "a.test", "b.test")
    topic, _ = await alice.start("0", bob)
    for i in range(1, 8):
        await alice.post(topic, str(i), bare(alice, bob))
    await bob.reads("7")
    cursor, texts = "", []
    while True:
        b = (await bob.iq("get", f"<mailbox xmlns='{N}'{cursor} max='3'/>"))[0]
        texts += [e for e in b]
        cursor = f" after='{b.get('cursor')}'"
        if b.get("complete") == "true":
            break
        assert len(b) == 3
    assert len(texts) == 8
    h = await bob.history(topic, "max='5'")
    assert [x.text for x in h] == list("76543")
    assert [x.text for x in await bob.history(topic, f"before='{h[-1].id}'")] == list("210")


async def test_strangers(who, _):
    alice, bob, carol, dave = await people(who, "a.test", "b.test", "a.test", "b.test")
    # Topics started by somebody whom the user has blocked
    await bob.iq("set", f"<block xmlns='urn:xmpp:blocking'><item jid='{carol.bare}'/></block>")
    topic, _ = await carol.start("Buy this", bob)
    assert carol.refused == [bob.bare]
    r = await carol.until(lambda r: r.change == "left")
    assert bob.bare not in r.members and r.author is None
    # In a topic of somebody else, their letters arrive, because a departure could go unnoticed otherwise
    topic, _ = await alice.start("Party", bob, carol)
    await says(carol, topic, "I come", (alice, bob, carol), bob)
    # Strangers can start only so many topics in a day
    for i in range(13):
        await alice.start(f"Card {i}", dave)
    r = await alice.until(lambda r: r.change == "left" and r.under != topic)
    assert r.author is None and r.members == [alice.bare]


# Losing access

async def test_access_lost(who, _):
    alice, bob, carol, dave = await people(who, "a.test", "b.test", "c.test", "b.test")
    topic, _ = await alice.start("Hello", bob, dave)
    await says(bob, topic, "Hi", (alice, bob, dave), alice, dave)
    await says(dave, topic, "Hey", (alice, bob, dave), alice, bob)
    await bob.fails("service-unavailable", "get", f"<correspondents xmlns='{N}'/>")
    # Both letters are still in Bob's mailbox, but Alice has blocked nobody and Bob has blocked Dave
    await bob.iq("set", f"<block xmlns='urn:xmpp:blocking'><item jid='{dave.bare}'/></block>")
    lost = lambda account: f"<access-lost xmlns='{N}' account='{account}' stamp='2027-01-09T08:15:40Z'/>"
    # No client can send the notice, wherever it is
    await bob.fails("forbidden", "set", lost(bob.bare), alice.bare)
    bob.w.write(f"<message to='{alice.bare}' id='forged'><forwarded xmlns='urn:xmpp:forward:0'>{lost(bob.bare)}</forwarded></message>".encode())
    assert (await bob.wait(lambda m: m.get("id") == "forged", "refusal")).get("type") == "error"
    # Another server can't either, nor one that is known only by dialback
    send = lambda x, account, from_: x.fails("forbidden", "set", f"<send xmlns='urn:test:mail' to='{alice.bare}' from='{from_}'>{lost(account)}</send>", x.host)
    await send(bob, carol.bare, "b.test")
    await send(bob, bob.bare, bob.bare)
    await send(carol, carol.bare, "c.test")
    assert not any(i.tag == T + "access-lost" for i in alice.items)
    lost_account = f"<account xmlns='{N}' enabled='true' lost='true'/>"
    # Only with a new identity key, and only once
    await bob.fails("not-allowed", "set", lost_account)
    new = await who("bob", "b.test", "new").setup(False, reset=True)
    await new.iq("set", lost_account)
    await new.fails("not-allowed", "set", lost_account)
    for _ in range(80):
        await alice.fetch()
        if n := [i for i in alice.items if i.tag == T + "access-lost"]:
            break
        await asyncio.sleep(0.1)
    assert len(n) == 1 and n[0].get("account") == bob.bare and n[0].get("stamp")
    await dave.fetch()
    assert not any(i.tag == T + "access-lost" for i in dave.items), "is blocked"


async def test_account(who, _):
    """Mail can be turned on and off"""
    alice, = await people(who, "a.test")
    bob = await who("bob", "b.test").setup(mail=False)
    bob.stores_keys = False  # it has no mail key
    ask = f"<account xmlns='{N}'/>"
    info = "<query xmlns='http://jabber.org/protocol/disco#info'/>"
    enabled = lambda el: el[0].get("enabled")
    features = lambda el: [f.get("var") for f in el[0]]
    assert enabled(await bob.iq("get", ask)) == "false" and N not in features(await bob.iq("get", info))
    await bob.fails("bad-request", "set", f"<account xmlns='{N}' enabled='yes'/>")
    await bob.iq("set", f"<account xmlns='{N}' enabled='true'/>")
    assert enabled(await bob.iq("get", ask)) == "true" and N in features(await bob.iq("get", info))
    await alice.start("Hello", bob)
    await bob.reads("Hello")
    await bob.iq("set", f"<account xmlns='{N}' enabled='false'/>")
    assert enabled(await bob.iq("get", ask)) == "false" and N not in features(await bob.iq("get", info))
    await alice.fails("service-unavailable", "get", ask, bob.bare)


async def test_push(who, _):
    alice, bob = await people(who, "a.test", "a.test")
    service = await who("carol", "a.test").setup()
    await bob.iq("set", f"<enable xmlns='urn:xmpp:push:0' jid='{service.full}' node='device'/>")
    await bob.close()
    pushed = lambda: service.wait(lambda m: m.tag.endswith("}iq") and m.find("{http://jabber.org/protocol/pubsub}pubsub") is not None, "push notification", 5)
    topic, _ = await alice.start("Hello", bob)
    await pushed()
    laptop = await who("bob", "a.test", "laptop").setup(False)
    await laptop.topic(topic, "muted='true'")
    await alice.post(topic, "Muted", bare(alice, bob))
    await laptop.reads("Muted")
    try:
        await pushed()
    except AssertionError:
        return
    raise AssertionError("pushed for a muted topic")


async def test_late_deleted_account(who, servers):
    alice, bob = await people(who, "a.test", "b.test")
    raw = secrets.token_bytes(100000)
    topic, _ = await alice.start("One", bob, files=f"<file size='100000' sha256='{sha(raw)}' url='{harness.upload.put(raw)}'/>")
    r = await bob.reads("One")
    name = hashlib.sha256(raw).hexdigest()
    files = lambda h: [f for _, _, fs in os.walk(servers[h].dir + "/data") for f in fs if f == name + ".bin"]
    assert len(files("a.test")) == 2 and len(files("b.test")) == 1  # once for the topic, once for all accounts of a host
    dave = await who("dave", "b.test").setup()
    await dave.iq("set", f"<delete xmlns='urn:test:mail' username='{bob.user}'/>", "b.test")
    assert not files("b.test")
    await alice.post(topic, "Two", bare(alice, bob))
    r = await alice.until(lambda r: r.change == "left")
    assert r.author is None and r.members == [alice.bare]
    await become_unknown(topic, alice)
    assert len(files("a.test")) == 1
    await alice.fetch(), await alice.fetch()
    await alice.run_tasks("a.test")
    assert not files("a.test")


# Servers that are away

async def test_restart_unreachable(who, servers):
    """Somebody is added while their server is away"""
    alice, bob, carol = all_ = await people(who, "a.test", "b.test", "a.test")
    await bob.close()
    servers["b.test"].stop()
    topic, first = await alice.start("One", bob, carol)
    assert alice.no_device == [bob.bare] and not alice.refused
    await carol.reads("One")
    await says(carol, topic, "Two", all_, alice, at_once=True)
    servers["b.test"].start()
    await bob.connect()
    x = await bob.until(lambda x: x.number == 2, timeout=90)
    assert x.text is None
    # Now Bob's device can be added, and he asks for the key of what he has missed
    r = await says(alice, topic, "Three", all_, bob, carol, at_once=True)
    assert alice.repeated == "proposals-pending" and r.epoch == 2
    await bob.iq("set", f"<wanted xmlns='{N}'><missing entry='{first.id}'/></wanted>", topic)
    await carol.wait(lambda m: m.find(T + "wanted") is not None, "request")
    await carol.hand_over(topic, [x], bob)
    assert (await bob.reads("One")).id == first.id and (await bob.reads("Two")).id == x.id


async def test_restart(who, servers):
    alice, bob, carol = await people(who, "a.test", "b.test", "a.test")
    topic, _ = await alice.start("One", bob, carol)
    await bob.reads("One")
    b, a = servers["b.test"], servers["a.test"]
    await bob.close()
    b.stop()
    await says(alice, topic, "Two", (alice, bob, carol), carol)
    await says(alice, topic, "Three", (alice, bob, carol), carol)
    await asyncio.sleep(1.5)
    # The topic's server restarts, too. Carol's departure is not forgotten either.
    await alice.close(), await carol.close()
    a.stop()
    b.start(), a.start()
    await alice.connect(), await carol.connect(), await bob.connect()
    await bob.reads("Three", 40)
    assert [r.text for r in bob.threads[topic, None]] == ["One", "Two", "Three"]
    assert (await says(bob, topic, "Four", (alice, bob, carol), alice)).number == 4
    # Leaving while the topic's server is away
    await alice.close(), await carol.close()
    a.stop()
    await bob.leave(topic)
    await asyncio.sleep(1)
    await bob.close()
    b.stop()
    a.start()
    await alice.connect()
    b.start()
    r = await alice.until(lambda r: r.change == "left", timeout=40)
    assert r.author == bob.bare
