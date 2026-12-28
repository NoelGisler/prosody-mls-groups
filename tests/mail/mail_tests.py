"""The scenarios. Each uses accounts of its own, so they run at the same time."""
import asyncio, hashlib, os, secrets, urllib.error
import xml.etree.ElementTree as ET
import mail_harness as harness
from mail_harness import N, T, NH, TH, Mail, Record, Error, b64, bin_, sha, download

side_id = lambda: secrets.token_hex(8)


async def people(who, *hosts):
    return [await who(n, h).setup() for n, h in zip(("alice", "bob", "carol", "dave", "erin", "frank"), hosts)]


def bare(*clients):
    return [c.bare for c in clients]


async def says(sender, topic, text, to, *readers, **more):
    r = await sender.post(topic, text, bare(*to), **more)
    for x in readers:
        assert (await x.reads(text)).id == r.id
    return r


async def become_unknown(topic, *clients):
    """Runs the daily tasks until the topic is deleted"""
    await asyncio.sleep(2.2)
    await clients[0].run_tasks(topic.split("@")[1])
    await clients[0].fails("item-not-found", "get", f"<history xmlns='{N}'/>", topic)


# Keys

async def test_keys(who, _):
    alice, bob, stranger = await people(who, "a.test", "b.test", "c.test")
    k = (await alice.iq("get", f"<keys xmlns='{N}'/>"))[0]
    assert k.find(T + "certificate").text == alice.certificate and bin_(k.find(T + "key-backup").text) == b"backup"
    # Others get the certificate only
    for x in (bob, stranger):
        c = (await x.iq("get", f"<certificate xmlns='{N}' topic='q7m2x9k4t8v3w6z1c5b0@mail.a.test'/>", alice.bare))[0]
        assert c.text == alice.certificate
    await bob.fails("item-not-found", "get", f"<certificate xmlns='{N}'/>", "nobody@a.test")
    await bob.fails("service-unavailable", "get", f"<keys xmlns='{N}'/>", alice.bare)
    await bob.fails("service-unavailable", "get", f"<mailbox xmlns='{N}'/>", alice.bare)
    # Another key needs 'replace'
    laptop = await who("alice", "a.test", "laptop").setup(False)
    old = alice.fingerprint
    new = harness.crypto("key", name=alice.bare + " new", jid=alice.bare)
    xml = f"<keys xmlns='{N}'%s><certificate>{new['certificate']}</certificate></keys>"
    await alice.fails("conflict", "set", xml % "")
    await alice.iq("set", f"<keys xmlns='{N}'><certificate>{alice.certificate}</certificate></keys>")
    await alice.iq("set", xml % " replace='stolen'")
    m = await laptop.wait(lambda m: m.find(T + "certificate") is not None, "new certificate")
    assert m.find(T + "certificate").text == new["certificate"]
    assert (await bob.iq("get", f"<certificate xmlns='{N}'/>", alice.bare))[0].text == new["certificate"]
    assert (await bob.iq("get", f"<certificate xmlns='{N}' fingerprint='{old}'/>", alice.bare))[0].text == alice.certificate
    await bob.fails("item-not-found", "get", f"<certificate xmlns='{N}' fingerprint='{'0' * 64}'/>", alice.bare)
    for junk in ("AAAA", b64(b"\xc6\x2a\x04" + bytes(50)), "no-base64"):
        await alice.fails("bad-request" if junk[0] == "n" else "not-acceptable", "set", f"<keys xmlns='{N}' replace='lost'><certificate>{junk}</certificate></keys>")
    # The link to the key for chat
    await bob.fails("item-not-found", "get", f"<key-link xmlns='{N}'/>", alice.bare)
    link = f"<key-link mail='{b64(bytes(154))}' chat='{b64(bytes(64))}'>{b64(b'<key-statement/>')}</key-link>"
    await alice.iq("set", f"<keys xmlns='{N}'>{link}</keys>")
    l = (await bob.iq("get", f"<key-link xmlns='{N}'/>", alice.bare))[0]
    assert bin_(l.text) == b"<key-statement/>" and l.get("mail") and l.get("chat")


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
    assert {N, NH} <= {f.get("var") for f in d} and ("collaboration", "mail-topics") in [(i.get("category"), i.get("type")) for i in d]
    # The service is found once, whether it is directly below the domain of the users or further down
    dave = await who("dave", "c.test").setup()
    for x, domain, service in ((alice, "a.test", "mail.a.test"), (dave, "c.test", "mail.xmpp.c.test")):
        items = (await x.iq("get", "<query xmlns='http://jabber.org/protocol/disco#items'/>", domain))[0]
        assert [i.get("jid") for i in items].count(service) == 1, ET.tostring(items)
    d = (await alice.iq("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", "a.test"))[0]
    assert NH + "#directory" in [f.get("var") for f in d]
    d = (await alice.iq("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", alice.bare))[0]
    assert N in [f.get("var") for f in d]
    s = (await alice.iq("get", f"<storage xmlns='{N}'/>"))[0]
    assert s.get("unfetched") == "keep" and s.get("backup-used") == "0"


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
    sealed = alice.seal(topic, "Booked", bare(*all_), "<end/>")
    xml = alice.post_xml(topic, "", bare(*all_), "<end/>", sealed=sealed)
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
    for change in (f"<add jid='{carol.bare}' history='some'/>", "<other xmlns='urn:test:other'/>", f"<other xmlns='{NH}'/>"):
        await alice.fails("feature-not-implemented", "set", post(alice, [*both, carol.bare], change), topic)
    await alice.fails("bad-request", "set", post(alice, both, f"<end/><objection xmlns='{NH}' entry='{first.id}'/>"), topic)
    # Starting
    new = "abcdefghij0123456789@mail.a.test"
    await alice.fails("jid-malformed", "set", post(alice, both, "<start/>", "short@mail.a.test"), "short@mail.a.test")
    await alice.fails("bad-request", "set", post(alice, both[::-1], "<start/>", new), new)
    await bob.fails("forbidden", "set", post(bob, both[::-1], "<start/>", new), new)
    await alice.fails("policy-violation", "set", post(alice, [alice.bare, *(f"u{i}@b.test" for i in range(200))], "<start/>", new), new)
    big = alice.post_xml(new, "x" * 210000, both, "<start/>", url=True)
    await alice.fails("policy-violation", "set", big, new)
    # Nothing of this has left a trace
    assert [r.id for r in await alice.history(topic)] == [first.id]
    # Members whose account has no mail are out at once
    topic, _ = await alice.start("Hi", dave, type("X", (), {"bare": "nobody@b.test"}))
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
                       (f"<history xmlns='{N}' before='{r2.id}'/>", "get"), (f"<position xmlns='{N}' read='{r.id}'/>", "set")):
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
    await bob.iq("set", f"<position xmlns='{N}' side='{s}' read='{r.id}'/>", topic)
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
    assert [x.number for x in h] == [2, 1] and not any(x.key for x in h)
    await bob.fetch()
    await bob.reseal(topic, [x for x in bob.threads[topic, None][::-1] if x.number < 3], erin)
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
        for xml, type_ in ((f"<history xmlns='{N}' before='%s'/>", "get"), (f"<position xmlns='{N}' read='%s'/>", "set")):
            a, b = await frank.fails("item-not-found", type_, xml % id_, topic), await frank.fails("item-not-found", type_, xml % unknown, topic)
            assert ET.tostring(a.element) == ET.tostring(b.element)
        key = harness.crypto("reseal", name=bob.bare, key=bob.threads[topic, None][0].key, to=frank.certificate)["key"]
        await bob.fails("item-not-found", "set", f"<reseal xmlns='{N}' jid='{frank.bare}'><key entry='{id_}'>{key}</key></reseal>", topic)
    # Receipts for what he can't see are left out
    await bob.iq("set", f"<position xmlns='{N}' delivered='{f.id}' read='{r.id}'/>", topic)
    p = (await frank.wait(lambda m: m.find(T + "positions") is not None, "receipt")).find(f"{T}positions/{T}position")
    assert p.get("delivered") == f.id and p.get("read") is None
    p = (await frank.iq("get", f"<positions xmlns='{N}'/>", topic))[0]
    assert len(p) == 1 and p[0].get("read") is None
    p = (await alice.iq("get", f"<positions xmlns='{N}'/>", topic))[0]
    assert p[0].get("read") == r.id
    # An earlier position is ignored
    await bob.iq("set", f"<position xmlns='{N}' delivered='{first.id}'/>", topic)
    p = (await alice.iq("get", f"<positions xmlns='{N}'/>", topic))[0]
    assert p[0].get("delivered") == f.id
    # Whom Frank adds can read as much as he can
    now = [*now, dave]
    r = await says(frank, topic, "Dave too", now, dave, change=f"<add jid='{dave.bare}' history='all'/>")
    assert r.since == {frank.bare: f.part, dave.bare: f.part} and r.number == 2
    await frank.fetch()
    await frank.reseal(topic, [x for x in frank.threads[topic, None] if x.id == f.id], dave)
    await dave.reads("Frank, hi")
    assert [x.id for x in await dave.history(topic)] == [r.id, f.id]


async def test_members_leave(who, _):
    all_ = alice, bob, carol, dave = await people(who, "a.test", "b.test", "c.test", "a.test")
    topic, _ = await alice.start("Hello", bob, carol, dave)
    s = side_id()
    await dave.post(topic, "Psst", bare(dave, carol), "<start/>", s)
    await carol.reads("Psst")
    # Removing
    r = await says(alice, topic, "Bye Dave", all_[:3], bob, change=f"<remove jid='{dave.bare}'/>")
    d = await dave.until(lambda x: x.change == "remove")
    assert d.id == r.id and d.key is None and d.data_el is None and r.members == bare(alice, bob, carol)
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
    # Blocking: no certificate for this topic, and nothing arrives
    await bob.leave(topic, " block='true'")
    await alice.until(lambda x: x.change == "left" and x.author == bob.bare)
    await alice.fails("item-not-found", "get", f"<certificate xmlns='{N}' topic='{topic}'/>", bob.bare)
    await alice.iq("get", f"<certificate xmlns='{N}'/>", bob.bare)
    back = lambda t: says(alice, topic, t, (alice, carol, bob), carol, change=f"<add jid='{bob.bare}' history='none'/>")
    await back("Bob again")
    r = await carol.until(lambda x: x.change == "left" and x.author is None and x.side is None, known=True)
    assert r.author is None and bob.bare not in r.members
    await bob.fetch()
    assert not [x for t in bob.threads.values() for x in t if x.text == "Bob again"]
    await bob.leave(topic, " block='false'")
    await alice.iq("get", f"<certificate xmlns='{N}' topic='{topic}'/>", bob.bare)
    await back("Bob at last")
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
    await bob.iq("set", f"<position xmlns='{N}' delivered='{r.id}'><unreadable entry='{r.id}'/></position>", topic)
    for x in (alice, laptop):
        p = (await x.wait(lambda m: m.find(T + "positions") is not None, "receipt")).find(f"{T}positions/{T}position")
        assert p.get("jid") == bob.bare and p.get("delivered") == r.id and p[0].get("entry") == r.id
    # Handing in the key again settles it
    await alice.fetch()
    await alice.reseal(topic, [alice.last(topic)], bob)
    await bob.until(lambda x: x.id == r.id, "entry with the new key")
    p = (await alice.iq("get", f"<positions xmlns='{N}'/>", topic))[0]
    assert len(p[0]) == 0
    await bob.fails("item-not-found", "set", f"<position xmlns='{N}' read='{sha(b'x')}'/>", topic)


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


async def test_missing_certificate(who, _):
    alice, bob = await people(who, "a.test", "b.test")
    kept = Mail.certificates.pop(bob.bare)
    topic, first = await alice.start("Hello", bob)
    r = await bob.until(lambda r: r.id == first.id)
    assert r.key is None and r.data_el is not None
    Mail.certificates[bob.bare] = kept
    await alice.fetch()
    await alice.reseal(topic, [alice.last(topic)], bob)
    await bob.reads("Hello")


async def test_useless_keys(who, _):
    """A member can hand over rubbish, but not take away what others have"""
    alice, bob, carol = await people(who, "a.test", "b.test", "a.test")
    topic, first = await alice.start("Hello", bob, carol)
    r = await bob.reads("Hello")
    # Carol's packet for Bob contains the key of another letter
    _, other = await carol.start("Other")
    wrong = (await carol.reads("Other")).key
    packet = harness.crypto("reseal", name=carol.bare, key=wrong, to=bob.certificate)["key"]
    await carol.iq("set", f"<reseal xmlns='{N}' jid='{bob.bare}'><key entry='{first.id}'>{packet}</key></reseal>", topic)
    x = await bob.until(lambda x: x.id == first.id and len(x.keys) == 2)
    assert x.text == "Hello" and x.keys == {None: r.key, carol.bare: packet}
    assert (await bob.history(topic))[0].keys == x.keys
    # The same from her again takes her own place only
    await carol.fetch()
    await carol.reseal(topic, [carol.threads[topic, None][0]], bob)
    x = await bob.until(lambda x: x.id == first.id)
    assert len(x.keys) == 2 and x.keys[None] == r.key and x.keys[carol.bare] != packet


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


# Bringing back what was deleted

async def test_late_revival(who, _):
    """Requirements, situation 4"""
    all_ = alice, bob, carol, dave, erin = await people(who, "a.test", "b.test", "a.test", "a.test", "b.test")
    four = all_[:4]
    topic, first = await alice.start("One", bob, carol, dave)
    await says(bob, topic, "Two", four)
    s = side_id()
    await bob.post(topic, "Side", bare(bob, carol, dave), "<start/>", s)
    before_removal = await alice.post(topic, "Three", bare(*four))
    for x in (alice, bob, carol, dave):
        await x.reads("Three"), await x.fetch()
    await bob.reads("Side"), await carol.reads("Side")
    last = await alice.post(topic, "Dave is out", bare(alice, bob, carol), f"<remove jid='{dave.bare}'/>")
    await bob.reads("Dave is out"), await carol.reads("Dave is out")
    await dave.until(lambda r: r.change == "remove")
    side_last = await bob.until(lambda r: r.side == s and r.change == "left", known=True)
    await become_unknown(topic, alice)

    restore = lambda e: f"<restore xmlns='{NH}'>{e}</restore>"
    # Dave has a genuine record in which he is a member, but it isn't the last one
    await dave.fails("conflict", "set", restore(before_removal.xml()), topic, "outdated")
    await dave.fails("item-not-found", "set", restore(last.xml()), topic)
    # A record that the service has not signed
    forged = Record(ET.fromstring(last.xml()))
    forged.raw = forged.raw.replace(b"alice", b"mallo")
    await bob.fails("not-acceptable", "set", restore(forged.xml(data=False)), topic, "unverifiable")
    forged.signature = harness.crypto("sign", name=alice.bare, data=b64(forged.raw))["signature"]
    await bob.fails("not-acceptable", "set", restore(forged.xml(data=False)), topic, "unverifiable")
    await bob.fails("bad-request", "set", restore(last.xml()), "q7m2x9k4t8v3w6z1c5b0@mail.a.test")
    await alice.fails("conflict", "set", alice.post_xml(topic, "x", [alice.bare], "<start/>"), topic, "address-taken")

    await bob.iq("set", restore(last.xml(data=False)), topic)
    await carol.iq("set", restore(last.xml(data=False)), topic)  # somebody else was faster
    three = alice, bob, carol
    r = await says(bob, topic, "Again?", three, alice, carol, change="<reopen/>")
    assert r.previous == last.id and r.number == last.number + 1 and r.part == first.part and r.owner == alice.bare
    # Erin gets everything, for which Bob supplies the letters
    r = await says(bob, topic, "Erin", (*three, erin), erin, change=f"<add jid='{erin.bare}' history='all'/>")
    await bob.fetch()
    old = [x for x in bob.threads[topic, None] if x.number <= last.number][::-1]
    # Erin asks for them. The server has only the record of the last one, and passes on what it doesn't know at all.
    await erin.iq("set", f"<wanted xmlns='{N}'>{''.join(f"<missing entry='{x.id}'/>" for x in old)}</wanted>", topic)
    w = await bob.wait(lambda m: m.find(T + "wanted") is not None, "request for letters")
    assert [m.get("entry") for m in w.find(T + "wanted")] == [x.id for x in old] and w.find(T + "wanted").get("jid") == erin.bare
    try:
        await bob.reseal(topic, old, erin)
        raise AssertionError("letters should be missing")
    except Error as e:
        assert e.app == "history-missing" and [m.get("entry") for m in e.element.find(T + "history-missing")] == [x.id for x in old]
    supply = lambda *e: f"<supply xmlns='{N}'>{''.join(e)}</supply>"
    await bob.fails("not-acceptable", "set", supply(old[2].xml()), topic)  # only from the latest to the earliest
    false = old[1].xml(signature=False).replace(b64(old[1].raw), b64(old[1].raw.replace(b"alice", b"mallo")))
    await bob.fails("not-acceptable", "set", supply(old[0].xml(), false), topic)
    wrong = old[1].xml().replace(old[1].data(), old[2].data())
    await bob.fails("bad-request", "set", supply(wrong), topic)
    await bob.iq("set", supply(*(x.xml() for x in old)), topic)
    await bob.reseal(topic, [bob.threads[topic, None][last.number], *old], erin)
    for t in ("One", "Two", "Three", "Dave is out"):
        await erin.reads(t)
    h = await erin.history(topic)
    assert [x.text for x in h] == ["Erin", "Again?", "Dave is out", "Three", "Two", "One"] and h[-1].previous is None, [(x.number, x.text) for x in h]
    # The side thread comes back by itself. Carol has left in the meantime.
    await carol.fails("item-not-found", "get", f"<history xmlns='{N}' side='{s}'/>", topic)
    await carol.leave(topic)
    await alice.until(lambda r: r.change == "left" and r.author == carol.bare)
    await alice.fails("item-not-found", "set", restore(side_last.xml()), topic)
    await bob.iq("set", restore(side_last.xml()), topic)
    r = await bob.until(lambda r: r.side == s and r.number == side_last.number + 1)
    assert r.change == "left" and r.members == [bob.bare] and r.previous == side_last.id


async def test_late_continue(who, _):
    """The old service has lost everything, or doesn't exist any more"""
    all_ = alice, bob, carol, frank = await people(who, "a.test", "b.test", "a.test", "c.test")
    old, first = await alice.start("One", bob, carol)
    await says(alice, old, "Frank", all_, change=f"<add jid='{frank.bare}' history='none'/>")
    await says(alice, old, "Three", all_)
    four = await says(carol, old, "Four", all_, alice, frank)
    last = await says(alice, old, "Five", all_, carol)
    await bob.reads("Four")
    new = "".join(secrets.choice("abcdefghij") for _ in range(20)) + "@mail.b.test"
    # Bob continues from "Four", which is the last one that he has
    continues = lambda old, entry, xml: f"<continues xmlns='{NH}' topic='{old}' entry='{entry}'>{xml}</continues>"
    post = lambda to, xml: bob.post_xml(new, "Going on", to, "<start/>", extra=continues(old, four.id, xml))
    await bob.fails("bad-request", "set", post(bare(*all_), ""), new)
    await bob.fails("bad-request", "set", post(bare(*all_), first.xml(data=False)), new)
    await bob.fails("bad-request", "set", post(bare(bob, alice, carol, frank), four.xml(data=False)), new)
    await bob.fails("bad-request", "set", post(bare(*all_), four.xml(data=False, signature=False)), new)
    await bob.fails("bad-request", "set", bob.post_xml(new, "x", bare(*all_), extra=continues(old, four.id, four.xml(data=False))), new)
    r = await bob.post(new, "Going on", bare(*all_), "<start/>", extra=continues(old, four.id, four.xml(data=False)))
    c = r.doc[1]
    assert r.doc[0].tag == T + "start" and c.tag == TH + "continues" and c.get("topic") == old and c.get("entry") == four.id and len(c) == 0
    assert r.previous is None and r.number == 1 and r.owner == alice.bare and r.since == {frank.bare: four.since[frank.bare]}
    for x in (alice, carol, frank):
        await x.reads("Going on")
    # Everybody can get the old record with its signature
    from_four = f"from='{four.id}'"
    for x in (alice, frank):
        assert [y.id for y in await x.history(new)] == [r.id]
        h = await x.history(new, from_four)
        assert [y.id for y in h] == [four.id] and h[0].signature == four.signature and h[0].topic == old
    # Alice has more, and objects
    o = await alice.post(new, "", bare(*all_), f"<objection xmlns='{NH}' entry='{last.id}'/>")
    assert o.changes[0].tag == TH + "objection" and o.changes[0].get("entry") == last.id
    await alice.fetch()
    three, last = alice.threads[old, None][2], alice.threads[old, None][4]
    supply = lambda *e: f"<supply xmlns='{N}'>{''.join(e)}</supply>"
    await alice.fails("not-acceptable", "set", supply(alice.threads[old, None][1].xml()), new)
    await alice.iq("set", supply(last.xml()), new)
    h = await bob.history(new, f"from='{last.id}'")
    assert [x.id for x in h] == [last.id, four.id] and h[0].signature == last.signature
    await alice.reseal(new, [alice.threads[old, None][4]], bob)
    x = await bob.until(lambda r: r.under == new and r.text == "Five")
    assert x.topic == old
    # The letter for a record that the server had without it
    try:
        await alice.reseal(new, [alice.threads[old, None][3]], bob)
        raise AssertionError("letter should be missing")
    except Error as e:
        assert e.app == "history-missing"
    await alice.iq("set", supply(alice.threads[old, None][3].xml(), three.xml()), new)
    await alice.reseal(new, [alice.threads[old, None][3], three], bob)
    # Frank still can't see what came before him
    assert [x.id for x in await frank.history(new, from_four)] == [four.id, three.id]
    await alice.iq("set", supply(alice.threads[old, None][1].xml(), alice.threads[old, None][0].xml()), new)
    ids = [x.id for x in await frank.history(new, from_four)]
    assert alice.threads[old, None][1].id == ids[-1] and first.id not in ids
    # Whoever has left the old topic isn't bothered by a continuation
    await carol.leave(new)
    await alice.until(lambda r: r.under == new and r.change == "left")
    again = "".join(secrets.choice("abcdefghij") for _ in range(20)) + "@mail.b.test"
    now = (await alice.history(new, "max='1'"))[0]
    await alice.fails("forbidden", "set", alice.post_xml(again, "x", now.members, "<start/>", extra=continues(new, now.id, now.xml())), again)  # not a user of b.test
    await bob.post(again, "Third home", bare(*all_), "<start/>", extra=continues(new, r.id, r.xml(data=False)))
    x = await alice.until(lambda x: x.under == again and x.change == "left")
    assert x.author is None and carol.bare not in x.members


async def test_late_without_history(who, _):
    """mail.xmpp.c.test offers Mail Topics only"""
    alice, bob, carol = all_ = await people(who, "c.test", "c.test", "c.test")
    d = (await alice.iq("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", "mail.xmpp.c.test"))[0]
    features = [f.get("var") for f in d]
    assert N in features and NH not in features
    topic, first = await alice.start("One", bob, service="mail.xmpp.c.test")
    await bob.reads("One")
    three, two = bare(*all_), bare(alice, bob)
    await alice.fails("feature-not-implemented", "set", alice.post_xml(topic, "x", two, f"<objection xmlns='{NH}' entry='{first.id}'/>"), topic)
    new = "abcdefghij0123456789@mail.xmpp.c.test"
    extra = f"<continues xmlns='{NH}' topic='{topic}' entry='{first.id}'>{first.xml(data=False)}</continues>"
    await bob.fails("feature-not-implemented", "set", bob.post_xml(new, "x", two, "<start/>", extra=extra), new)
    # Earlier letters of a running topic belong to the base
    r = await says(bob, topic, "Two", all_, alice, carol, change=f"<add jid='{carol.bare}' history='all'/>")
    assert r.number == 2 and r.since == {}
    await bob.fetch()
    await bob.reseal(topic, [bob.threads[topic, None][0]], carol)
    assert (await carol.reads("One")).id == first.id
    assert [x.text for x in await carol.history(topic)] == ["Two", "One"]
    # Supplying what the server has changes nothing, and nothing else is accepted
    supply = lambda e: f"<supply xmlns='{N}'>{e.xml()}</supply>"
    _, other = await bob.start("Other", service="mail.xmpp.c.test")
    await bob.iq("set", supply(first), topic)
    await bob.fails("not-acceptable", "set", supply(other), topic)
    # A deleted topic stays deleted, and nobody can take its address
    await become_unknown(topic, alice)
    await alice.fails("service-unavailable", "set", f"<restore xmlns='{NH}'>{r.xml(data=False)}</restore>", topic)
    await alice.fails("item-not-found", "set", alice.post_xml(topic, "x", three), topic)
    await alice.fails("conflict", "set", alice.post_xml(topic, "x", three, "<start/>"), topic, "address-taken")
    topic, r = await alice.start("Three", bob, carol, service="mail.xmpp.c.test")
    await carol.reads("Three")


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
    assert [m.get("entry") for m in k] == [r2.id] and 0 < int(k.get("backup-used")) < 5000
    mine = bob.threads[topic, None]
    store = lambda *e, t=topic: f"<store xmlns='{N}' topic='{t}'>{''.join(e)}</store>"
    await bob.fails("not-allowed", "set", store(mine[1].xml(mine[1].key), t="x@mail.a.test"))
    await bob.iq("set", store(mine[1].xml(mine[1].key), mine[0].xml(mine[0].key)))
    k = (await bob.topic(topic, "keep='yes'"))[0]
    assert len(k) == 0
    used = int(k.get("backup-used"))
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
    assert [t.get("keep") for t in phone.items if t.tag == T + "topic"] == ["yes"]

    # What doesn't fit any more
    await says(alice, topic, "x" * 50000, (alice, bob), bob, url=True)
    await bob.fetch()
    assert [t.get("keep") for t in bob.items if t.tag == T + "topic"][-1] == "partial"
    e = await bob.fails("resource-constraint", "set", f"<topic xmlns='{N}' jid='{topic}' keep='yes'/>", app="backup-full")
    f = e.element.find(T + "backup-full")
    assert f.get("limit") == "60000" and int(f.get("needed")) > 50000 and 0 < int(f.get("used")) < 10000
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
    c = (await bob.iq("get", f"<correspondents xmlns='{N}'/>"))[0]
    assert [x.get("jid") for x in c] == bare(alice, dave)
    await bob.iq("set", f"<correspondents xmlns='{N}'><forget jid='{dave.bare}'/></correspondents>")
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
    new = harness.crypto("key", name=bob.bare + " new", jid=bob.bare)
    xml = f"<keys xmlns='{N}' replace='lost'><certificate>{new['certificate']}</certificate></keys>"
    await bob.iq("set", xml)
    await bob.iq("set", xml)
    for _ in range(80):
        await alice.fetch()
        if n := [i for i in alice.items if i.tag == T + "access-lost"]:
            break
        await asyncio.sleep(0.1)
    assert len(n) == 1 and n[0].get("account") == bob.bare and n[0].get("stamp")
    await dave.fetch()
    assert not any(i.tag == T + "access-lost" for i in dave.items), "was taken from the list"
    # One a day at most
    new = harness.crypto("key", name=bob.bare + " newer", jid=bob.bare)
    await bob.iq("set", f"<keys xmlns='{N}' replace='lost'><certificate>{new['certificate']}</certificate></keys>")
    await asyncio.sleep(1)
    await alice.fetch()
    assert len([i for i in alice.items if i.tag == T + "access-lost"]) == 1


async def test_directory(who, _):
    erin, = await people(who, "a.test")
    ask = lambda service: erin.iq("get", f"<service-keys xmlns='{NH}' service='{service}' directory='keys.b.test'/>")
    directory = await erin.service_certificate("keys.b.test")
    expected = await erin.service_certificate("mail.a.test")

    async def history(service):
        r = (await ask(service))[0]
        harness.crypto("verify", certificate=directory, data=r.text, signature=r.get("signature"))
        d = ET.fromstring(bin_(r.text))
        assert d.tag == TH + "service-history" and d.get("service") == service and d.get("stamp")
        return d
    for _ in range(100):  # mail.a.test registers after its start; the reply is kept for a day, so ask the directory itself
        r = (await erin.iq("get", f"<service-keys xmlns='{NH}' service='mail.a.test'/>", "keys.b.test"))[0]
        if len(ET.fromstring(bin_(r.text))):
            break
        await asyncio.sleep(0.2)
    d = await history("mail.a.test")
    assert len(d) == 1 and d[0].text == expected and d[0].get("first") <= d[0].get("last")
    assert len(await history("mail.nowhere.test")) == 0
    # Only a server can register, and only over an authenticated connection
    await erin.fails("forbidden", "set", f"<register-service xmlns='{NH}'/>", "keys.b.test")
    carol = await who("carol", "c.test").setup()
    await carol.fails("not-authorized", "set", f"<send xmlns='urn:test:mail' to='keys.b.test'><register-service xmlns='{NH}'/></send>", "mail.xmpp.c.test")
    assert len(await history("mail.xmpp.c.test")) == 0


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
    await dave.fails("item-not-found", "get", f"<certificate xmlns='{N}'/>", bob.bare)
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
