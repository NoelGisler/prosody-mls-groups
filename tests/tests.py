"""The scenarios. Each uses accounts of its own, so they run at the same time."""
import asyncio, urllib.error, urllib.parse, urllib.request, base64, hashlib, os, secrets
import harness, datetime
import xml.etree.ElementTree as ET
from harness import channel_of, C, GC, RC, G, M, MAM, SID, HINTS, Device, Error, b64, SR, RSM

SERVICE = "groups.a.test"


def learn(created):
    """Remembers the channels of a new space, and returns their addresses"""
    g = created.get("jid")
    channels = [(f"{g}/{c.get('id')}", c.get("private") == "true") for c in created.findall("{*}channel")]
    harness.main_channel[g] = next(a for a, private in channels if not private)
    harness.private_channels |= {a for a, private in channels if private}
    return [a for a, _ in channels]


def sealed(text):
    """What a client would have encrypted: the servers only see Base64"""
    return b64(b"\0" * 12 + text.encode() + b"\0" * 16)


def det(text):
    return f"<details>{sealed(text)}</details>"


def title(el):
    d = el.find("{*}details")
    return None if d is None or not d.text else base64.b64decode(d.text)[12:-16].decode()


async def group_of(alice, *others, policy="", name="Balcony"):
    """Alice creates a group chat, which is a space with one channel, and the MLS group for it"""
    for o in others:
        await alice.befriend(o)
    members = "".join(f"<member jid='{o.bare}'/>" for o in others)
    r = (await alice.iq("set", f"<create xmlns='{G}' service='{SERVICE}'>{det(name)}<policy {policy}/>{members}</create>"))[0]
    g = r.get("jid")
    learn(r)
    assert all(m.get("status") == "invited" for m in r.findall("{*}member")), "invitations"
    for o in others:
        await alice.entry(g, lambda e, m: any(a.get("jid") == o.bare for a in e.iter(f"{{{G}}}add")), f"entry for {o.bare}")
        await o.entry(g, lambda e, m: any(a.get("jid") == o.bare for a in e.iter(f"{{{G}}}add")), "own entry")
    if "none" not in policy:
        await alice.start(g)
        ep = await alice.commit(g)
        for o in others:
            await o.at_epoch(g, ep)
    return g


async def say(sender, conv, text, *readers):
    id_, _ = sender.message(conv, text)
    for r in readers:
        await r.reads(id_, text)
    return id_


def error_for(id_):
    return lambda m: m.get("type") == "error" and m.get("id") == id_


async def refused(client, id_, condition, app=None):
    e = Error(await client.wait(error_for(id_), "error"))
    assert (e.condition, e.app) == (condition, app), str(e)


# MLS, account side

async def test_linking(who, _):
    phone = await who("alice", "a.test").setup()
    laptop = who("alice", "a.test", "laptop")
    await laptop.connect()
    await laptop.iq("get", f"<devices xmlns='{M}'/>")
    laptop.key = laptop.m("device", account=laptop.bare)["key"]
    n1, n2 = secrets.token_bytes(32), secrets.token_bytes(32)
    linked = bytes([len(laptop.bare)]) + laptop.bare.encode() + bytes.fromhex(laptop.id) + b"\x08\x07\x20" + base64.b64decode(laptop.key)
    commitment = b64(hashlib.sha256(b"XMPP-MLS Link Commit v1\0" + linked + n1).digest())
    r = await laptop.iq("set", f"<register xmlns='{M}' device='{laptop.id}' name='Laptop'><signature-key scheme='0x0807'>{laptop.key}</signature-key><commitment>{commitment}</commitment></register>")
    assert r[0].get("status") == "pending"
    note = await phone.wait(lambda m: m.find(f"{{{M}}}devices/{{{M}}}device[@status='pending']") is not None, "pending device")
    pending = note.find(f"{{{M}}}devices/{{{M}}}device[@status='pending']")
    assert pending.find("{*}commitment").text == commitment and pending.get("name") is None
    # not visible to others, and can't publish yet
    bob = await who("bob", "b.test").setup()
    seen = (await bob.iq("get", f"<devices xmlns='{M}'/>", phone.bare))[0]
    assert [d.get("id") for d in seen] == [phone.id] and seen[0].get("name") is None
    await laptop.fails("forbidden", "set", f"<publish xmlns='{M}' device='{laptop.id}'><key-package>AAAA</key-package></publish>", app="inactive-device")

    confirm = f"<confirm xmlns='{M}' device='{laptop.id}' identity-key='{phone.pub}' nonce='{b64(n2)}'/>"
    await laptop.fails("item-not-found", "set", f"<reveal xmlns='{M}' device='{laptop.id}' nonce='{b64(n1)}'/>")
    await phone.iq("set", confirm)
    await phone.fails("conflict", "set", confirm)
    c = (await laptop.wait(lambda m: m.find(f"{{{M}}}confirm") is not None, "confirm")).find(f"{{{M}}}confirm")
    assert c.get("nonce") == b64(n2) and c.get("identity-key") == phone.pub
    await laptop.iq("set", f"<reveal xmlns='{M}' device='{laptop.id}' nonce='{b64(n1)}'/>")
    c = (await phone.wait(lambda m: m.find(f"{{{M}}}reveal") is not None, "reveal")).find(f"{{{M}}}reveal")
    assert c.get("nonce") == b64(n1)

    # a certificate for the wrong key is refused, the right one accepted
    wrong = phone.m("certify", identity=phone.bare, account=phone.bare, device=laptop.id)["certificate"]
    phone.m("certify", identity=phone.bare, account=phone.bare, device=phone.id)
    await phone.fails("bad-request", "set", f"<approve xmlns='{M}' device='{laptop.id}'><certificate>{wrong}</certificate></approve>", app="invalid-certificate")
    cert = laptop.m("certify", identity=phone.bare, account=phone.bare, device=laptop.id)["certificate"]
    await phone.iq("set", f"<approve xmlns='{M}' device='{laptop.id}'><certificate>{cert}</certificate></approve>")
    await laptop.wait(lambda m: m.find(f"{{{M}}}devices/{{{M}}}device[@id='{laptop.id}'][@status='active']") is not None, "approval")
    assert await laptop.publish(3) == 3


async def test_registration(who, _):
    alice = await who("alice", "a.test").setup()
    # another identity key
    other = who("alice", "a.test", "other")
    await other.connect()
    other.pub = __import__("harness").mls("identity", name="x-" + alice.bare)["public"]
    other.m("device", account=alice.bare)
    other.cert = other.m("certify", identity="x-" + alice.bare, account=alice.bare, device=other.id)["certificate"]
    await other.fails("conflict", "set", other.registration())
    # a damaged certificate
    broken = who("alice", "a.test", "broken")
    broken.pub, broken.cert = alice.pub, alice.cert[:-6] + "AAAA=="
    broken.w = None
    await other.fails("bad-request", "set", broken.registration(), app="invalid-certificate")
    # The server keeps no backup of the identity key
    for type_, xml in (("get", f"<recovery xmlns='{M}'/>"), ("set", f"<recovery xmlns='{M}'>{b64(secrets.token_bytes(60))}</recovery>")):
        await alice.fails("feature-not-implemented", type_, xml)
    # others can't ask for it, or act on the account
    bob = await who("bob", "b.test").setup()
    await bob.fails("forbidden", "set", f"<remove-device xmlns='{M}' device='{alice.id}'/>", alice.bare)
    await bob.fails("forbidden", "set", f"<claim xmlns='{M}' suite='0x0001'/>", alice.bare)
    # an account that does not exist looks like one without devices
    assert len((await bob.iq("get", f"<devices xmlns='{M}'/>", "nobody@a.test"))[0]) == 0
    # reset
    await other.iq("get", f"<devices xmlns='{M}'/>")
    await other.iq("set", other.registration("reset-identity"))
    note = await alice.wait(lambda m: (d := m.find(f"{{{M}}}devices")) is not None and d.get("identity-key") == other.pub, "reset")
    assert [d.get("id") for d in note.find(f"{{{M}}}devices")] == [other.id]
    # the ID of a removed device can't be used again
    await alice.fails("forbidden", "set", alice.registration(), app="inactive-device")


async def direct_chat(alice, bob, alice2):
    await alice.start(bob.bare)
    ep = await alice.commit(bob.bare)
    await bob.at_epoch(alice.bare, ep)
    await alice2.at_epoch(bob.bare, ep)
    await say(alice, bob.bare, "hello", bob)
    await say(bob, alice.bare, "hi", alice)


async def test_direct_chat(who, _):
    """Over two servers, with two devices on one side"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    alice2 = await who("alice", "a.test", "laptop").setup(first=False)
    await direct_chat(alice, bob, alice2)
    # exists already
    to, w = bob.ds(alice.bare)
    await bob.fails("conflict", "get", f"<parameters xmlns='{M}'{w}/>", to)
    # the notifications are in the archive, for devices that were offline
    names = {c.tag.split("}")[1] for m in await bob.archive() for c in m if c.tag.startswith("{" + M)}
    assert {"commit", "welcome", "encrypted"} <= names, names
    # a third party gets nothing
    carol = await who("carol", "b.test").setup()
    for r in (f"<state xmlns='{M}' with='{alice.bare}'/>", f"<state xmlns='{M}' with='{bob.bare}'/>"):
        try:
            await carol.iq("get", r, to)
            raise AssertionError("an outsider got the state")
        except Error:
            pass

    # Bob links another device: the DS notices and proposes it
    bob2 = await who("bob", "b.test", "tablet").setup(first=False)
    for _ in range(100):
        if any("proposals" in c.tag for m in alice.inbox for c in m):
            break
        await asyncio.sleep(0.1)
    await asyncio.sleep(0.5)
    ep = await alice.commit(bob.bare)
    await bob2.at_epoch(alice.bare, ep)
    await bob.at_epoch(alice.bare, ep)
    await say(bob2, alice.bare, "from my tablet", alice)

    # and removes it again
    alice.inbox.clear()
    await bob.iq("set", f"<remove-device xmlns='{M}' device='{bob2.id}'/>")
    await alice.wait(lambda m: m.find(f"{{{M}}}proposals") is not None, "removal")
    ep = await alice.commit(bob.bare)
    await bob.at_epoch(alice.bare, ep)
    await say(alice, bob.bare, "without the tablet", bob)
    try:
        await bob2.rejoin(alice.bare)
        raise AssertionError("a removed device came back")
    except Error as e:
        assert e.app == "inactive-device", e


async def reset_identity(who, user, host, resource="new"):
    """Another device of the user that starts over with a new identity key"""
    new = who(user, host, resource)
    await new.connect()
    ident = resource + "-" + new.bare
    new.pub = harness.mls("identity", name=ident)["public"]
    harness.Device.identities[ident] = new.pub
    new.m("device", account=new.bare)
    new.cert = new.m("certify", identity=ident, account=new.bare, device=new.id)["certificate"]
    await new.iq("get", f"<spaces xmlns='{G}'/>")
    await new.iq("set", new.registration("reset-identity"))
    return new


def leaf_count(device, conv):
    return len(device.m("members", conv=conv)["list"])


async def state_of(device, conv):
    to, w = device.ds(conv)
    return (await device.iq("get", f"<state xmlns='{M}'{w}/>", to))[0]


async def test_obsolete_add(who, _):
    """A device is removed, and the identity reset, while the Add for the device is pending"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    conv = bob.bare
    await alice.start(conv)
    await bob.at_epoch(alice.bare, await alice.commit(conv))
    alice.inbox.clear()
    tablet = await who("bob", "b.test", "tablet").setup(first=False)
    await alice.wait(lambda m: m.find(f"{{{M}}}proposals") is not None, "addition")
    new = await reset_identity(who, "bob", "b.test")
    await new.publish(2)
    await alice.wait(lambda m: m.find(f"{{{M}}}proposals") is not None, "removal of the phone")
    await asyncio.sleep(0.5)
    # The Add for the new device has to wait: a commit with both identity keys would be invalid
    assert len((await state_of(alice, conv)).findall("{*}proposals/{*}proposal")) == 2
    ep = await alice.commit(conv)
    assert len(alice.follow_up) == 2, "removal of the tablet, addition of the new device"
    m = await alice.wait(lambda m: m.find(f"{{{M}}}commit[@epoch='{ep - 1}']") is not None, "commit")
    p = m.find(f"{{{M}}}proposals")
    assert p.get("epoch") == str(ep) and p.get("with") == conv and [x.text for x in p] == [x.text for x in alice.follow_up]
    assert alice.pending_proposals(conv) == 2
    assert leaf_count(alice, conv) == 2
    ep = await alice.commit(conv)
    await new.at_epoch(alice.bare, ep)
    assert leaf_count(alice, conv) == 2
    await say(alice, conv, "new keys", new)
    assert tablet.epoch(alice.bare) is None, "the obsolete device got a Welcome"
    assert not [m for m in tablet.inbox if (w := m.find(f"{{{M}}}welcome")) is not None and tablet.id in str([d.attrib for d in w])]


async def test_restart_join_after_reset(who, servers):
    """The new device joins while the leaf with the old identity key is still there"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    conv = bob.bare
    await alice.start(conv)
    await bob.at_epoch(alice.bare, await alice.commit(conv))
    alice.inbox.clear()
    new = await reset_identity(who, "bob", "b.test")
    await alice.wait(lambda m: m.find(f"{{{M}}}proposals") is not None, "removal of the phone")
    s = await state_of(new, alice.bare)
    ep, p = int(s.get("epoch")), s.find("{*}proposals")
    assert p.get("epoch") == str(ep) and len(p) == 1
    await new.rejoin(alice.bare)
    await alice.at_epoch(conv, ep + 1)
    assert leaf_count(alice, conv) == 3
    # The proposals that the external commit has ended are listed with it, and issued again
    assert len(new.follow_up) == 1, "the removal comes with the result"
    m = await alice.wait(lambda m: m.find(f"{{{M}}}commit[@epoch='{ep}']") is not None, "external commit")
    assert m.find(f"{{{M}}}proposals").get("epoch") == str(ep + 1) and len(m.find(f"{{{M}}}proposals")) == 1
    r = await alice.commits(conv, after=ep)
    assert len(r[0].findall("{*}proposal")) == 1 and [x.tag.split("}")[1] for x in r] == ["commit", "proposals"]
    r = await alice.commits(conv)
    assert [x.tag.split("}")[1] for x in r] == ["proposals"] and r[0].get("epoch") == str(ep + 1)
    # The DS reads its state from storage before the next commit
    await alice.close()
    for s in servers.values():
        s.stop()
    for s in servers.values():
        s.start()
    alice.on_message.clear()
    await alice.connect()
    await alice.returns()
    for _ in range(20):
        try:
            ep = await alice.commit(conv)
            break
        except Error as e:
            if e.condition not in ("remote-server-not-found", "remote-server-timeout", "service-unavailable"):
                raise
            await asyncio.sleep(1)
    assert leaf_count(alice, conv) == 2
    assert int((await state_of(alice, conv)).get("epoch")) == ep


async def test_claims(who, _):
    """Which requests for KeyPackages are answered"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()

    async def claim(frm, attr=""):
        r = await alice.iq("set", f"<send xmlns='urn:test:tasks' from='{frm}' to='{bob.bare}'><claim xmlns='{M}' suite='0x0001'{attr}/></send>", "a.test")
        return [d.findtext("{*}key-package") for d in r[0]]
    with_ = f" with='{alice.bare}'"
    first = await claim(alice.bare, with_)
    assert len(first) == 1 and first[0]
    assert not await claim(alice.bare), "claims to be a group"
    assert not await claim(alice.bare, " with='someone@a.test'"), "with is not the sender"
    # Publishing adds to the supply, unless the device wants to replace it
    assert await bob.publish(2) == 6
    old_last = bob.last_resort
    assert await bob.publish(1, " replace='true'") == 1
    a, b, c = [(await claim(alice.bare, with_))[0] for _ in range(3)]
    assert b == c == bob.last_resort != old_last and a != b
    await bob.fails("bad-request", "set", f"<publish xmlns='{M}' device='{bob.id}' replace='true'/>")
    assert (await claim(alice.bare, with_))[0] == bob.last_resort, "a refused request has deleted something"


async def test_follow_up(who, _):
    """Proposals that a commit leaves over come with the commit and the Welcome"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    conv = bob.bare
    await alice.start(conv)
    await bob.at_epoch(alice.bare, await alice.commit(conv))
    # A session that is not available still gets what the DS sends
    quiet = who("bob", "b.test", "quiet")
    await quiet.connect(presence=False)
    await quiet.iq("get", f"<devices xmlns='{M}'/>")
    alice.inbox.clear()
    tablet = await who("bob", "b.test", "tablet").setup(first=False)
    await alice.wait(lambda m: m.find(f"{{{M}}}proposals") is not None, "first addition")
    # Alice commits before she has seen the second one
    alice.accepting = False
    laptop = await who("bob", "b.test", "laptop").setup(first=False)
    await alice.wait(lambda m: m.find(f"{{{M}}}proposals") is not None, "second addition")
    alice.accepting = True
    ep = await alice.commit(conv)
    assert len(alice.follow_up) == 1
    await tablet.at_epoch(alice.bare, ep)
    m = await tablet.wait(lambda m: m.find(f"{{{M}}}welcome") is not None, "welcome")
    assert m.find(f"{{{M}}}proposals").get("epoch") == str(ep) and tablet.pending_proposals(alice.bare) == 1
    m = await quiet.wait(lambda m: m.find(f"{{{M}}}commit") is not None, "commit without presence")
    assert m.find(f"{{{M}}}proposals") is not None and m.get("type", "normal") == "normal"
    # so the new device can commit at once. Meanwhile, Bob's phone misses everything.
    bob.accepting = False
    ep = await tablet.commit(alice.bare)
    await laptop.at_epoch(alice.bare, ep)
    await bob.iq("set", f"<remove-device xmlns='{M}' device='{laptop.id}'/>")
    await alice.wait(lambda m: (p := m.find(f"{{{M}}}proposals")) is not None and p.get("epoch") == str(ep), "removal")
    await bob.catch_up(alice.bare)
    bob.accepting = True
    assert bob.epoch(alice.bare) == ep and bob.pending_proposals(alice.bare) == 1
    ep = await bob.commit(alice.bare)
    await alice.at_epoch(conv, ep)
    await say(bob, alice.bare, "all caught up", alice)
    await tablet.at_epoch(alice.bare, ep)
    assert not alice.problems and not tablet.problems, (alice.problems, tablet.problems)


async def test_note_to_self(who, _):
    phone = await who("alice", "a.test").setup()
    laptop = await who("alice", "a.test", "laptop").setup(first=False)
    me = phone.bare
    assert await phone.start(me) == 1
    await laptop.at_epoch(me, await phone.commit(me))
    # After a reset of the identity no old leaf can commit, so the group starts over
    id_ = phone.group_id(me)
    new = await reset_identity(who, "alice", "a.test")
    m = await new.wait(lambda m: m.find(f"{{{M}}}reset") is not None, "reset")
    assert m.find(f"{{{M}}}reset").get("group-id") == id_
    assert await new.start(me) == 0


async def test_commit_rules(who, _):
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    alice2 = await who("alice", "a.test", "laptop").setup(first=False)
    await direct_chat(alice, bob, alice2)
    conv = bob.bare
    to, w = alice.ds(conv)
    # a removal that the server did not propose
    index = next(i for i, a, _ in alice.m("members", conv=conv)["list"] if a == bob.bare)
    for d in (alice,):
        try:
            await d.commit(conv, rogue_remove=index)
            raise AssertionError("rogue removal accepted")
        except Error as e:
            assert (e.condition, e.app) == ("bad-request", "invalid-commit"), e
    # an old epoch
    ep = alice.epoch(conv)
    old = alice.commit_xml(alice.m("commit", conv=conv), ep, w)
    alice.m("clear", conv=conv)
    await bob.commit(alice.bare)
    e = await alice.fails("conflict", "set", old, to, app="stale-epoch")
    assert e.app_el.get("epoch") == str(ep + 1) and e.app_el.get("group-id") == alice.group_id(conv)
    await alice.at_epoch(conv, ep + 1)
    # somebody else's leaf
    c = alice.m("commit", conv=conv)
    alice.m("clear", conv=conv)
    await bob.fails("bad-request", "set", bob.commit_xml(c, ep + 1, bob.ds(alice.bare)[1]), to, app="invalid-commit")
    # a GroupInfo of another epoch
    c2 = alice.m("commit", conv=conv)
    alice.m("clear", conv=conv)
    await alice.fails("bad-request", "set", alice.commit_xml({**c, "group_info": c2["group_info"]}, ep + 1, w), to, app="invalid-commit")
    # and after all this, things still work
    await bob.at_epoch(alice.bare, await alice.commit(conv))
    await say(alice, conv, "still fine", bob)
    # catching up
    r = await alice.commits(conv, after=0)
    assert [int(x.get("epoch")) for x in r] == list(range(int(r.get("epoch")))), [x.get("epoch") for x in r]
    assert len(r[0].findall("{*}proposal")) == 2
    # lost state: rejoin replaces the old leaf
    n = len(alice.m("members", conv=conv)["list"])
    await bob.rejoin(alice.bare)
    await alice.at_epoch(conv, bob.epoch(alice.bare))
    assert len(alice.m("members", conv=conv)["list"]) == n
    await say(bob, alice.bare, "back again", alice)
    # but not all the time
    try:
        for _ in range(8):
            await bob.rejoin(alice.bare)
        raise AssertionError("no limit")
    except Error as e:
        assert e.condition == "resource-constraint", e
    # Only the current group can be replaced
    old_id, other = alice.group_id(conv), b64(secrets.token_bytes(24))
    await alice.fails("item-not-found", "get", f"<commits xmlns='{M}'{w} after='0' group-id='{other}'/>", to)
    for attr in ("after='0'", f"group-id='{old_id}'"):
        await alice.fails("bad-request", "get", f"<commits xmlns='{M}'{w} {attr}/>", to)
    await alice.fails("bad-request", "set", f"<reset xmlns='{M}'{w}/>", to)
    await alice.fails("item-not-found", "set", f"<reset xmlns='{M}'{w} group-id='{other}'/>", to)
    await state_of(alice, conv)
    old = alice.m("commit", conv=conv)
    alice.m("clear", conv=conv)
    reset = f"<reset xmlns='{M}'{w} group-id='{old_id}'/>"
    await alice.iq("set", reset, to)
    m = await alice.wait(lambda m: m.find(f"{{{M}}}reset") is not None, "reset")
    assert m.find(f"{{{M}}}reset").get("group-id") == old_id and conv in alice.reset_seen
    await alice.fails("item-not-found", "get", f"<state xmlns='{M}'{w}/>", to)
    # Late requests for the old group don't harm the new one
    await alice.start(conv)
    await alice.fails("item-not-found", "set", reset, to)
    e = await alice.fails("conflict", "set", alice.commit_xml(old, 0, w), to, app="stale-epoch")
    assert e.app_el.get("epoch") == "0" and e.app_el.get("group-id") == alice.group_id(conv) != old_id
    await bob.at_epoch(alice.bare, await alice.commit(conv))
    await say(alice, conv, "a fresh start", bob)


# Groups

async def test_group(who, _):
    """The main path: two servers, additions, messages, removal"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "b.test").setup()
    g = await group_of(alice, bob, policy="add='admin'")
    id_ = await say(alice, g, "one", alice, bob)
    e, m = await bob.entry(g, lambda e, m: m.get("id") == id_)
    assert e.get("actor") == alice.bare and e.get("stamp") and m.find(f"{{{SID}}}stanza-id[@by='{g}']") is not None
    seq = int(e.get("seq"))
    await say(bob, g, "two", alice, bob)

    # Repeating a message does not create another entry
    alice.message(g, "one", id_=id_, data="AAAA")
    await alice.entry(g, lambda e, m: m.get("id") == id_)
    e, _ = await alice.entry(g, lambda e, m: m.get("id") == id_)
    assert int(e.get("seq")) == seq
    assert int((await alice.state(g)).get("seq")) == seq + 1

    # Bob may not add anybody, Alice may; the entry has the proposals in it
    await bob.fails("forbidden", "set", f"<change xmlns='{G}'><add jid='{carol.bare}'/></change>", g)
    await alice.befriend(carol)
    early = bob.m("encrypt", conv=g, text="too early", aad="AAAA")["data"]
    r = await alice.change(g, f"<add jid='{carol.bare}'/>")
    assert r[0].get("status") == "invited" and r[0].get("jid") == carol.bare
    e, m = await alice.entry(g, lambda e, m: e.find("{*}change/{*}add[@jid='%s']" % carol.bare) is not None)
    assert m.find(f"{{{M}}}proposals") is not None and e.get("version") == e.get("seq")
    # No message while proposals are pending
    mid, _ = bob.message(g, "too early", data=early)
    await refused(bob, mid, "conflict", "proposals-pending")
    ep = await alice.commit(g)
    for d in (bob, carol):
        await d.at_epoch(g, ep)
    await say(carol, g, "three", alice, bob, carol)

    # Removal: Carol is cut off at once
    await alice.change(g, f"<remove jid='{carol.bare}'/>")
    await carol.wait(lambda m: (x := m.find(f"{{{G}}}spaces/{{{G}}}space")) is not None and x.get("status") == "none", "removal")
    assert g not in (await carol.spaces())[0]
    await carol.fails("item-not-found", "get", f"<state xmlns='{G}'/>", g)
    mid, _ = carol.message(g, "let me in", data=early)
    await refused(carol, mid, "item-not-found")
    ep = await alice.commit(g)
    await bob.at_epoch(g, ep)
    await say(alice, g, "four", bob)
    assert not any(t == "four" for t in carol.plain.values())

    # Bob finds everything in his own archive, without gaps, and with one query
    seqs = [int(x.get("seq")) for m in await bob.archive() if (x := m.find(f"{{{G}}}entry")) is not None and x.get("seq")]
    assert seqs == list(range(seqs[0], seqs[0] + len(seqs))), seqs
    assert title((await bob.spaces())[0][g]) == "Balcony"


async def test_group_devices(who, _):
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    g = await group_of(alice, bob)
    # A second device sees the group without joining, and is proposed
    bob.inbox.clear()
    laptop = await who("bob", "b.test", "laptop").setup(first=False)
    assert (await laptop.spaces())[0][g].get("status") == "member"
    e, _ = await bob.entry(g, lambda e, m: m.find(f"{{{M}}}proposals") is not None)
    assert e.get("actor") is None and e.get("version") is None
    ep = await bob.commit(g)
    await laptop.at_epoch(g, ep)
    await alice.at_epoch(g, ep)
    await say(laptop, g, "from my laptop", alice, bob, laptop)
    # A device without KeyPackages joins by itself, while its Add can't be proposed
    tablet = await who("bob", "b.test", "tablet").setup(first=False, packages=0)
    await tablet.rejoin(g)
    await alice.at_epoch(g, tablet.epoch(g))
    await say(tablet, g, "and my tablet", alice, laptop)


def receipts(client):
    """The IDs for which a server has said that they were delivered"""
    return [x.get("id") for m in client.inbox for d in m.iterfind(f"{{{SR}}}delivered") for x in d.iterfind(f"{{{SR}}}message")]


async def holds(client, id_, **query):
    """Whether a message is (still) in the user's archive"""
    return any(m.get("id") == id_ for m in await client.archive(**query))


async def receipt(client, id_):
    await client.wait(lambda m: m.find(f"{{{SR}}}delivered/{{{SR}}}message[@id='{id_}']") is not None, f"receipt for {id_}")


async def test_delivery_chat(who, _):
    """The cache is emptied once all devices have a message, and the server says that it was delivered"""
    alice, bob, carol = [await who(u, h).setup() for u, h in (("alice", "a.test"), ("bob", "b.test"), ("carol", "a.test"))]
    laptop = await who("bob", "b.test", "laptop").setup(first=False)
    info = (await bob.iq("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", bob.bare))[0]
    assert info.find(f"{{*}}feature[@var='{SR}']") is not None
    await alice.befriend(bob)
    await alice.start(bob.bare)
    ep = await alice.commit(bob.bare)
    for d in (bob, laptop):
        await d.at_epoch(alice.bare, ep)
    for d in (alice, bob, laptop):
        await d.manage()

    id_ = await say(alice, bob.bare, "one", bob, laptop)
    assert await holds(bob, id_)
    await asyncio.sleep(6)
    assert id_ not in receipts(alice), "a receipt before any device confirmed"
    await bob.ack()
    await receipt(alice, id_)
    assert await holds(bob, id_), "deleted although one device has not confirmed it"
    await laptop.ack()
    assert not await holds(bob, id_), "still cached"

    # Clients can't claim that something was delivered
    alice.w.write(f"<message id='forged' to='{bob.bare}'><delivered xmlns='{SR}'><message id='x'/></delivered></message>".encode())
    await refused(alice, "forged", "not-allowed")

    # Not for strangers
    await carol.start(bob.bare)
    ep = await carol.commit(bob.bare)
    for d in (bob, laptop):
        await d.at_epoch(carol.bare, ep)
    id2 = await say(carol, bob.bare, "hello stranger", bob, laptop)
    await bob.ack()
    await laptop.ack()
    assert not await holds(bob, id2)
    await asyncio.sleep(6)
    assert id2 not in receipts(carol)

    # Notes to oneself don't stay either
    bob.w.write(f"<message type='chat' id='note' to='{bob.bare}'><body>x</body><store xmlns='{HINTS}'/></message>".encode())
    await asyncio.sleep(1)
    await bob.ack()
    await laptop.ack()
    assert not await holds(bob, "note"), [m.get("id") for m in await bob.archive()]

    # A message for one device only
    for_laptop = lambda i, device: f"<message type='chat' id='{i}' to='{bob.bare}'><single-device xmlns='{M}' id='{device}'/><body>x</body><store xmlns='{HINTS}'/></message>"
    bob.w.write(for_laptop("s0", "nosuchdevice").encode())
    await refused(bob, "s0", "item-not-found")
    bob.inbox.clear()
    bob.w.write(for_laptop("s1", laptop.id).encode())
    await laptop.wait(lambda m: m.get("id") == "s1", "message for this device")
    await asyncio.sleep(0.5)
    assert not [m for m in bob.inbox if m.get("id") == "s1" or "s1" in [x.get("id") for x in m.iter()]]
    assert await holds(laptop, "s1")
    await laptop.ack()
    assert not await holds(laptop, "s1")


async def test_delivery_missed(who, _):
    """A device is told if messages that it has not fetched were deleted, here because a stranger sent too many"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    laptop = await who("bob", "b.test", "laptop").setup(first=False)
    for d in (bob, laptop):
        await d.manage()
    send = lambda i: alice.w.write(f"<message type='chat' id='{i}' to='{bob.bare}'><body>x</body><store xmlns='{HINTS}'/></message>".encode())
    send("m0")
    await bob.wait(lambda m: m.get("id") == "m0")
    seen = await laptop.wait(lambda m: m.get("id") == "m0")
    after = seen.find(f"{{{SID}}}stanza-id[@by='{bob.bare}']").get("id")
    await bob.ack()
    await laptop.ack()
    await laptop.close()
    for i in range(1, 15):
        send(f"m{i}")
    await bob.wait(lambda m: m.get("id") == "m14")
    assert not await holds(bob, "m1") and await holds(bob, "m14"), [m.get("id") for m in await bob.archive()]
    again = who("bob", "b.test", "laptop")
    again.id, again.accepting = laptop.id, False
    await again.connect()
    await again.iq("get", f"<devices xmlns='{M}' device='{again.id}'/>")
    query = f"<query xmlns='{MAM}'><set xmlns='{RSM}'><after>{after}</after></set></query>"
    await again.fails("item-not-found", "set", query)
    await again.archive()
    await again.iq("set", query)


async def test_delivery_space(who, _):
    """The space learns how far members have got, and sends reports about reading to those named"""
    alice, bob, carol = [await who(u, h).setup() for u, h in (("alice", "a.test"), ("bob", "b.test"), ("carol", "a.test"))]
    await bob.manage()  # everything that arrives for the group counts
    g = await group_of(alice, bob, carol)
    id_ = await say(alice, g, "one", bob, carol)
    e, _x = await bob.entry(g, lambda e, m: m.get("id") == id_)
    seq = int(e.get("seq"))
    positions = lambda: alice.iq("get", f"<positions xmlns='{SR}'/>", g)
    of = lambda r, d: [int(p.get("seq")) for p in r[0] if p.get("jid") == d.bare]
    await asyncio.sleep(2)
    assert not of(await positions(), bob), "a position before a device confirmed"
    await bob.ack()
    for _ in range(50):
        r = await positions()
        if of(r, bob) == [seq]:
            break
        await asyncio.sleep(0.2)
    assert of(r, bob) == [seq], ET.tostring(r)
    assert not r[0].findall(f"{{*}}position/{{*}}missing")
    # Clients can't report for their account
    bob.w.write(f"<message id='forged' to='{g}'><delivered xmlns='{SR}' seq='1'/></message>".encode())
    await refused(bob, "forged", "not-allowed")

    carol.inbox.clear()
    bob.inbox.clear()
    def report(i):
        data = alice.m("encrypt", conv=g, text=f"{channel_of(g)}|read", aad=b64(bytes([1, len(i)]) + i.encode()))["data"]
        alice.w.write(f"<message type='groupchat' id='{i}' to='{channel_of(g)}'><encrypted xmlns='{M}'>{data}</encrypted>"
                      f"<only-for xmlns='{G}'><account jid='{bob.bare}'/></only-for></message>".encode())
    report("read1")
    m = await bob.wait(lambda m: m.get("id") == "read1", "report")
    assert m.find(f"{{{G}}}only-for") is not None and not list(m.find(f"{{{G}}}only-for")) and int(m.find(f"{{{G}}}entry").get("after")) >= seq
    await asyncio.sleep(0.5)
    assert not [m for m in carol.inbox if m.get("id") == "read1"]
    assert await holds(bob, "read1") and not await holds(carol, "read1")
    await bob.ack()

    await alice.change(g, "<policy read-positions='false'/>")
    assert len((await positions())[0]) == 0
    report("read2")
    await refused(alice, "read2", "not-allowed")


async def test_group_info(who, _):
    """Names and pictures are opaque to the servers; a group chat has one channel"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    g = await group_of(alice, bob)
    s = await alice.state(g)
    assert s.find("{*}policy").get("type") == "groupchat" and title(s) == "Balcony"
    await alice.fails("not-allowed", "set", f"<change xmlns='{G}'><new-channel/></change>", g)
    await alice.fails("bad-request", "set", f"<change xmlns='{G}'><info><name>readable</name></info></change>", g)
    picture = sealed("a picture")
    ref = "6f1c0de58a7b4e2f93d1a4c7705be812"
    await alice.change(g, f"<picture id='{ref}'>{picture}</picture>")
    carol = await who("carol", "b.test").setup()
    r = await carol.iq("get", f"<picture xmlns='{G}' id='{ref}'/>", g)
    assert r[0].text == picture
    await carol.fails("item-not-found", "get", f"<picture xmlns='{G}' id='wrong'/>", g)
    await alice.change(g, "<policy type='space'/>")
    await alice.change(g, f"<new-channel>{det('second')}</new-channel>")
    await alice.fails("not-allowed", "set", f"<change xmlns='{G}'><policy type='groupchat'/></change>", g)


CP, PR = "urn:xmpp:contact-permissions:0", "urn:xmpp:profile:0"


async def permit(client, content):
    r = await client.iq("set", f"<change xmlns='{CP}'>{content}</change>", client.bare)
    return int(r[0].get("version"))


async def test_contact_permissions(who, _):
    """The list replaces the roster: flags, strangers and the online status"""
    alice, bob, carol = [await who(u, h).setup() for u, h in (("alice", "a.test"), ("bob", "b.test"), ("carol", "b.test"))]
    laptop = await who("alice", "a.test", "laptop").setup(first=False)
    info = (await bob.iq("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", alice.bare))[0]
    for feature in (CP, PR):
        assert info.find(f"{{*}}feature[@var='{feature}']") is not None, "not told to non-contacts"

    empty = (await alice.iq("get", f"<list xmlns='{CP}'/>", alice.bare))[0]
    assert empty.get("version") == "0" and not list(empty)
    version = await permit(alice, f"<contact jid='{bob.bare}' saved='true'/>")
    await laptop.wait(lambda m: m.find(f"{{{CP}}}changed") is not None, "changed")
    await permit(alice, f"<contact jid='{bob.bare}' calls='false'/>")
    r = (await alice.iq("get", f"<list xmlns='{CP}' version='{version}'/>", alice.bare))[0]
    entry = r.find(f"{{{CP}}}contact")
    assert entry.attrib == {"jid": bob.bare, "saved": "true", "calls": "false"}, entry.attrib
    now = r.get("version")
    r = (await alice.iq("get", f"<list xmlns='{CP}' version='{now}'/>", alice.bare))[0]
    assert r.get("version") == now and not list(r)
    for bad in (f"<contact jid='{bob.bare}' name='Bob'/>", f"<contact jid='{bob.bare}' online='maybe'/>",
                f"<contact jid='{bob.bare}'><note/></contact>", "<contact jid='a@b/c'/>"):
        await alice.fails("bad-request", "set", f"<change xmlns='{CP}'><contact jid='{carol.bare}'/>{bad}</change>", alice.bare)
    assert carol.bare not in ET.tostring((await alice.iq("get", f"<list xmlns='{CP}'/>", alice.bare))[0]).decode(), "not all or nothing"
    await bob.fails("forbidden", "get", f"<list xmlns='{CP}'/>", alice.bare)

    # Online status: only while an app is in use, and only for those with the flag
    watch = f"<watch xmlns='{CP}'/>"
    r = await bob.iq("get", watch, alice.bare)
    assert r[0].get("state") == "false"
    await carol.fails("service-unavailable", "get", watch, alice.bare)
    await alice.iq("set", f"<using xmlns='{CP}' active='true'/>", alice.bare)
    state = lambda value: lambda m: m.find(f"{{{CP}}}online") is not None and m.find(f"{{{CP}}}online").get("state") == value
    await bob.wait(state("true"), "online")
    bob.inbox.clear()
    await alice.iq("set", f"<using xmlns='{CP}' active='false'/>", alice.bare)
    await asyncio.sleep(1)
    assert not [m for m in bob.inbox if state("false")(m)], "a short interruption shows"
    await bob.wait(state("false"), "offline")
    await permit(alice, f"<contact jid='{bob.bare}' online='false'/>")
    bob.inbox.clear()
    await alice.iq("set", f"<using xmlns='{CP}' active='true'/>", alice.bare)
    await asyncio.sleep(1)
    assert not [m for m in bob.inbox if m.find(f"{{{CP}}}online") is not None]
    await bob.fails("service-unavailable", "get", watch, alice.bare)

    # Strangers can write, unless the user turns that off
    message = lambda i, to: f"<message type='chat' id='{i}' to='{to.bare}'><body>x</body><store xmlns='{HINTS}'/></message>"
    carol.w.write(message("c1", alice).encode())
    await alice.wait(lambda m: m.get("id") == "c1", "message of a stranger")
    await permit(alice, "<defaults strangers='false'/>")
    carol.w.write(message("c2", alice).encode())
    await refused(carol, "c2", "service-unavailable")
    await asyncio.sleep(0.3)
    assert not await holds(alice, "c2")
    await carol.fails("service-unavailable", "get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", alice.bare)
    bob.w.write(message("b1", alice).encode())
    await alice.wait(lambda m: m.get("id") == "b1", "message of a contact")


async def test_profiles(who, _):
    """Picture and bio are handed out by the flags, and only in their one size"""
    alice, bob, carol = [await who(u, h).setup() for u, h in (("alice", "a.test"), ("bob", "b.test"), ("carol", "a.test"))]
    picture, bio = b64(b"p" * 32796), b64(b"b" * 2076)
    part = lambda name, data, key="41d8e2b6c7a90f35": f"<part name='{name}' key='{key}'>{data}</part>"
    store = lambda content: f"<store xmlns='{PR}'>{content}</store>"
    r = await alice.iq("set", store(part("picture", picture) + part("bio", bio)), alice.bare)
    assert [p.get("version") for p in r[0]] == ["1", "1"]
    for bad in (part("bio", b64(b"b" * 2075)), part("bio", bio, "XYZ"), part("name", bio), ""):
        await alice.fails("bad-request", "set", store(bad), alice.bare)
    await bob.fails("forbidden", "set", store(part("bio", bio)), alice.bare)
    fetch = f"<fetch xmlns='{PR}'/>"
    await bob.fails("service-unavailable", "get", fetch, alice.bare)
    await permit(alice, f"<contact jid='{bob.bare}'/>")
    r = await bob.iq("get", fetch, alice.bare)
    assert {p.get("name"): p.text for p in r[0]} == {"picture": picture, "bio": bio}
    r = await bob.iq("get", f"<fetch xmlns='{PR}' picture='1' bio='1'/>", alice.bare)
    assert [(p.get("name"), p.text) for p in r[0]] == [("picture", None), ("bio", None)]
    await permit(alice, f"<contact jid='{bob.bare}' picture='false'/>")
    r = await bob.iq("get", fetch, alice.bare)
    assert [p.get("name") for p in r[0]] == ["bio"]
    await permit(alice, f"<contact jid='{bob.bare}' bio='false'/>")
    await bob.fails("service-unavailable", "get", fetch, alice.bare)
    await carol.fails("service-unavailable", "get", fetch, alice.bare)
    r = await alice.iq("get", fetch, alice.bare)
    await bob.fails("service-unavailable", "get", fetch, "nobody@a.test")


async def test_contact_flags(who, _):
    """The flags decide about invitations and receipts"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    # Bob has written to nobody and saved nobody, but Alice is known to him
    await permit(bob, f"<contact jid='{alice.bare}' delivered='false'/>")
    async def invited(name):
        r = (await alice.iq("set", f"<create xmlns='{G}' service='{SERVICE}'>{det(name)}<member jid='{bob.bare}'/></create>"))[0]
        return (await bob.spaces())[0][r.get("jid")].get("status")

    assert await invited("unsaved") == "invited"
    await permit(bob, f"<contact jid='{alice.bare}' saved='true'/>")
    assert await invited("saved") == "member"
    await permit(bob, f"<contact jid='{alice.bare}' saved='false'/>")
    await bob.manage()
    await alice.start(bob.bare)
    ep = await alice.commit(bob.bare)
    await bob.at_epoch(alice.bare, ep)
    id_ = await say(alice, bob.bare, "one", bob)
    await bob.ack()
    await asyncio.sleep(7)
    assert id_ not in receipts(alice)
    await permit(bob, f"<contact jid='{alice.bare}' delivered=''/>")
    id2 = await say(alice, bob.bare, "two", bob)
    await bob.ack()
    await receipt(alice, id2)


async def test_delete_file(who, _):
    """A device deletes a file that was only for it (Encrypted Device Sync, section 6.6)"""
    alice, bob = [await who(u, h).setup() for u, h in (("alice", "a.test"), ("bob", "b.test"))]
    UP, DS = "urn:xmpp:http:upload:0", "urn:xmpp:device-sync:0"
    info = (await alice.iq("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", "upload.a.test"))[0]
    assert info.find(f"{{*}}feature[@var='{DS}#delete-file']") is not None

    slot = (await alice.iq("get", f"<request xmlns='{UP}' filename='portion' size='5'/>", "upload.a.test"))[0]
    put, get = slot.find(f"{{{UP}}}put"), slot.find(f"{{{UP}}}get").get("url")
    path = urllib.parse.urlparse(get).path

    def http(method, data=None, headers={}):
        q = urllib.request.Request(f"http://127.0.0.1:5280{path}", data, {"Host": "upload.a.test", **headers}, method=method)
        try:
            with urllib.request.urlopen(q) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    delete = f"<delete-file xmlns='{DS}' url='{get}'/>"
    await alice.fails("item-not-found", "set", delete, "upload.a.test")
    auth = put.find(f"{{{UP}}}header").text
    assert await asyncio.to_thread(http, "PUT", b"12345", {"Authorization": auth}) == 201
    assert await asyncio.to_thread(http, "GET") == 200
    await bob.fails("item-not-found", "set", delete, "upload.a.test")
    assert await asyncio.to_thread(http, "GET") == 200
    await alice.iq("set", delete, "upload.a.test")
    assert await asyncio.to_thread(http, "GET") in (404, 410)
    await alice.fails("item-not-found", "set", delete, "upload.a.test")


async def test_group_invitation(who, _):
    """Strangers are asked"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "a.test").setup()
    r = (await alice.iq("set", f"<create xmlns='{G}' service='{SERVICE}'>{det("Strangers")}<member jid='{bob.bare}'/><member jid='{carol.bare}'/><member jid='nobody@b.test'/></create>"))[0]
    g = r.get("jid")
    learn(r)
    assert {m.get("jid"): m.get("status") for m in r.findall("{*}member")} == {bob.bare: "invited", carol.bare: "invited", "nobody@b.test": "failed"}
    await alice.start(g)
    groups, r = await bob.spaces()
    assert groups[g].get("status") == "invited" and groups[g].get("inviter") == alice.bare and title(groups[g]) == "Strangers" and groups[g].get("type") == "groupchat"
    expires = datetime.datetime.fromisoformat(groups[g].get("expires"))
    assert 5 < (expires - datetime.datetime.now(datetime.timezone.utc)).total_seconds() < 9, expires
    ver = r.get("ver")
    await bob.fails("item-not-found", "get", f"<state xmlns='{G}'/>", g)
    # A client can't go around its account server
    await bob.fails("forbidden", "set", f"<accept xmlns='{G}'/>", g)
    await bob.iq("set", f"<accept xmlns='{G}' space='{g}'/>")
    e, m = await alice.entry(g, lambda e, m: e.find("{*}change/{*}add[@jid='%s']" % bob.bare) is not None)
    assert e.find("{*}change/{*}add").get("name") is None and e.get("actor") == alice.bare
    ep = await alice.commit(g)
    await bob.at_epoch(g, ep)
    await say(bob, g, "thanks", alice)
    groups, r = await bob.spaces(f" ver='{ver}'")
    assert r.get("partial") == "true" and groups[g].get("status") == "member"
    # Declining is not visible to the group
    await carol.iq("set", f"<decline xmlns='{G}' space='{g}'/>")
    s = await alice.state(g)
    assert s.find("{*}member[@jid='%s']" % carol.bare).get("status") == "invited"
    # An invitation is withdrawn
    dave = await who("dave", "b.test").setup()
    await alice.change(g, f"<add jid='{dave.bare}'/>")
    assert (await dave.spaces())[0][g].get("status") == "invited"
    await alice.change(g, f"<remove jid='{dave.bare}'/>")
    await dave.wait(lambda m: (x := m.find(f"{{{G}}}spaces/{{{G}}}space")) is not None and x.get("status") == "none", "withdrawal")
    await dave.fails("item-not-found", "set", f"<accept xmlns='{G}' space='{g}'/>")
    # and Bob does not see invitations at all
    assert (await bob.state(g)).find("{*}member[@jid='%s']" % carol.bare) is None


async def test_group_link(who, _):
    alice, bob, carol, dave = [await who(u, h).setup() for u, h in (("alice", "a.test"), ("bob", "b.test"), ("carol", "b.test"), ("dave", "a.test"))]
    g = await group_of(alice, policy="join='link'")
    token = (await alice.state(g)).find("{*}link").get("token")
    assert len(token) >= 16
    await bob.fails("item-not-found", "get", f"<preview xmlns='{G}' token='wrong'/>", g)
    await bob.fails("item-not-found", "get", f"<preview xmlns='{G}' token='wrong'/>", "doesnotexist@" + SERVICE)
    p = (await bob.iq("get", f"<preview xmlns='{G}' token='{token}'/>", g))[0]
    assert p.get("members") == "1" and title(p) == "Balcony" and p.get("type") == "groupchat"
    await bob.fails("item-not-found", "set", f"<join xmlns='{G}' space='{g}' token='wrong'/>")
    r = await bob.iq("set", f"<join xmlns='{G}' space='{g}' token='{token}'/>")
    assert r[0].get("status") == "member"
    await alice.entry(g, lambda e, m: e.get("actor") == bob.bare)
    await bob.at_epoch(g, await alice.commit(g))
    await say(bob, g, "found the link", alice)
    assert (await bob.state(g)).find("{*}link") is None
    # With approval
    await alice.change(g, "<policy approval='true'/>")
    r = await carol.iq("set", f"<join xmlns='{G}' space='{g}' token='{token}'/>")
    assert r[0].get("status") == "requested"
    e, _ = await alice.entry(g, lambda e, m: e.find("{*}change/{*}member[@status='requested']") is not None, "notice for admins")
    assert e.get("seq") is None
    await alice.change(g, f"<add jid='{carol.bare}'/>")
    await alice.entry(g, lambda e, m: e.find("{*}change/{*}add[@jid='%s']" % carol.bare) is not None)
    await carol.at_epoch(g, await alice.commit(g))
    await say(carol, g, "approved", alice, bob)
    # Ban
    await alice.change(g, f"<ban jid='{carol.bare}'/>")
    e, _ = await bob.entry(g, lambda e, m: e.find("{*}change/{*}remove[@jid='%s']" % carol.bare) is not None)
    assert "ban" not in str([c.tag for c in e.iter()])
    await carol.wait(lambda m: any(x.get("status") == "none" for x in m.iter(f"{{{G}}}space")), "end of the membership")
    await carol.fails("item-not-found", "set", f"<join xmlns='{G}' space='{g}' token='{token}'/>")
    # A new link
    await alice.change(g, "<new-link/>")
    await dave.fails("item-not-found", "set", f"<join xmlns='{G}' space='{g}' token='{token}'/>")
    # Rejection
    token = (await alice.state(g)).find("{*}link").get("token")
    await dave.iq("set", f"<join xmlns='{G}' space='{g}' token='{token}'/>")
    await alice.change(g, f"<remove jid='{dave.bare}'/>")
    await dave.wait(lambda m: (x := m.find(f"{{{G}}}spaces/{{{G}}}space")) is not None and x.get("status") == "none", "rejection")


async def test_group_roles(who, _):
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "a.test").setup()
    g = await group_of(alice, bob, carol, policy="encryption='none'")
    c = channel_of(g).split("/")[1]
    await alice.change(g, f"<channel id='{c}' send='admin'/>")
    send = lambda d, i: d.w.write(f"<message type='groupchat' to='{channel_of(g)}' id='{i}'><body>hey</body></message>".encode())
    send(bob, "r1")
    await refused(bob, "r1", "forbidden")
    await bob.fails("forbidden", "set", f"<change xmlns='{G}'><role jid='{bob.bare}' role='owner'/></change>", g)
    # all or nothing
    before = await alice.state(g)
    await alice.fails("item-not-found", "set", f"<change xmlns='{G}'>{det("X")}<role jid='nobody@a.test' role='admin'/></change>", g)
    after = await alice.state(g)
    assert after.get("version") == before.get("version") and title(after) == "Balcony"
    r = await alice.change(g, f"<role jid='{bob.bare}' role='admin'/>{det("Roof")}")
    v = int(r.get("version"))
    e, _ = await carol.entry(g, lambda e, m: e.get("version") == str(v))
    assert len(e.find("{*}change")) == 2
    # nothing new, no entry
    assert (await alice.change(g, f"<role jid='{bob.bare}' role='admin'/>")).get("version") == str(v)
    send(bob, "r2")
    await carol.entry(g, lambda e, m: m.get("id") == "r2")
    # an admin can't touch the owner, other admins or roles
    for x in (f"<remove jid='{alice.bare}'/>", f"<ban jid='{alice.bare}'/>", f"<role jid='{carol.bare}' role='admin'/>", "<delete/>"):
        await bob.fails("forbidden", "set", f"<change xmlns='{G}'>{x}</change>", g)
    s = await alice.state(g, f" since='{v - 1}'")
    assert [c.get("version") for c in s.findall("{*}change")] == [str(v)] and s.find("{*}details") is None
    # the owner leaves, the admin takes over
    await alice.iq("set", f"<leave xmlns='{G}' space='{g}'/>")
    e, _ = await carol.entry(g, lambda e, m: e.find("{*}change/{*}remove") is not None)
    assert e.find("{*}change/{*}role").attrib == {"jid": bob.bare, "role": "owner"} and e.get("actor") == alice.bare
    await alice.fails("item-not-found", "get", f"<state xmlns='{G}'/>", g)
    # from none to mls, and not back
    await bob.change(g, f"<policy encryption='mls'/><channel id='{c}' send='member'/>")
    await bob.fails("not-allowed", "set", f"<change xmlns='{G}'><policy encryption='none'/></change>", g)
    send(bob, "r3")
    await refused(bob, "r3", "bad-request")
    await bob.start(g)
    await carol.at_epoch(g, await bob.commit(g))
    await say(carol, g, "now encrypted", bob)
    await bob.change(g, "<delete/>")
    await carol.wait(lambda m: (x := m.find(f"{{{G}}}spaces/{{{G}}}space")) is not None and x.get("status") == "none", "deletion")
    await bob.fails("item-not-found", "get", f"<state xmlns='{G}'/>", g)


async def test_group_messages(who, _):
    """Moderation, short-lived messages, forged elements"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    g = await group_of(alice, bob)
    id_ = await say(bob, g, "something bad", alice)
    e, m = await alice.entry(g, lambda e, m: m.get("id") == id_)
    seq, sid = int(e.get("seq")), m.find(f"{{{SID}}}stanza-id[@by='{g}']").get("id")
    # A new policy applies to later messages only
    assert e.get("expire") is None
    c = channel_of(g).split("/")[1]
    await alice.change(g, f"<channel id='{c}' expire='3600'/>")
    later = await say(alice, g, "for an hour", bob)
    e, _ = await bob.entry(g, lambda e, m: m.get("id") == later)
    assert e.get("expire") == "3600"
    await alice.change(g, f"<channel id='{channel_of(g).split('/')[1]}' expire='0'/>")

    typing, _ = bob.message(g, "typing", hint="no-store")
    e, _ = await alice.entry(g, lambda e, m: m.get("id") == typing)
    assert e.get("seq") is None and e.get("actor") == bob.bare and int(e.get("after")) >= seq

    data = bob.m("encrypt", conv=g, text=f"{channel_of(g)}|forged", aad=b64(b"\x01\x01f"))["data"]
    bob.sent["f"] = "forged"
    bob.w.write(f"<message type='groupchat' id='f' to='{channel_of(g)}'><entry xmlns='{G}' seq='1' actor='{alice.bare}'/><encrypted xmlns='{M}'>{data}</encrypted></message>".encode())
    e, m = await alice.entry(g, lambda e, m: m.get("id") == "f")
    assert len(m.findall(f"{{{G}}}entry")) == 1 and e.get("actor") == bob.bare
    for bad in (f"<commit xmlns='{M}' epoch='1'/>", "<body>plain</body>",
                *(f"<encrypted xmlns='{M}'>{data}</encrypted><{x}>plain</{x}>" for x in ("body", "subject", "thread"))):
        bob.w.write(f"<message type='groupchat' id='bad' to='{channel_of(g)}'>{bad}</message>".encode())
        await refused(bob, "bad", "bad-request")

    mod = f"<moderate xmlns='urn:xmpp:message-moderate:1' id='{sid}'><retract xmlns='urn:xmpp:message-retract:1'/><reason>no</reason></moderate>"
    await bob.fails("forbidden", "set", mod, channel_of(g))
    await alice.iq("set", mod, channel_of(g))
    _x, retraction = await bob.entry(g, lambda e, m: m.find("{urn:xmpp:message-retract:1}retract") is not None)
    assert not [x for x in retraction.iter() if x.tag.endswith("reason")]
    # A message that the space does not know any more can be deleted, too
    await alice.iq("set", mod.replace(sid, "gone-long-ago"), channel_of(g))
    await bob.entry(g, lambda e, m: m.find("{urn:xmpp:message-retract:1}retract[@id='gone-long-ago']") is not None)
    for d in (alice, bob):
        old = [m for m in await d.archive() if m.get("id") == id_]
        assert len(old) == 1 and old[0].find(f"{{{M}}}encrypted") is None and old[0].find(f"{{{G}}}entry").get("deleted") == "true"
    old = [m for m in await alice.archive(to=g) if m.get("id") == id_]
    assert old[0].find(f"{{{M}}}encrypted") is None and old[0].find(f"{{{G}}}entry").get("seq") == str(seq)

    # Bob only gets what happened since he is a member
    since = int((await bob.state(g)).find("{*}member[@jid='%s']" % bob.bare).get("since"))
    seqs = [int(m.find(f"{{{G}}}entry").get("seq")) for m in await bob.archive(to=g)]
    assert seqs[0] == since and seqs == sorted(seqs), (since, seqs)
    # Fake groups don't get through
    alice.w.write(f"<message type='groupchat' id='fake' to='{bob.bare}'><entry xmlns='{G}' seq='9'/><body>spam</body></message>".encode())
    await alice.wait(error_for("fake"), "error")


async def test_restart_gap(who, servers):
    """b.test is down while messages are sent, then gets what it has missed"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    g = await group_of(alice, bob)
    await say(alice, g, "before", bob)
    await bob.close()
    servers["b.test"].stop()
    ids = [await say(alice, g, f"missed {i}", alice) for i in range(3)]
    servers["b.test"].start()
    bob2 = who("bob", "b.test")
    bob2.accepting = False
    await bob2.connect()
    await bob2.iq("get", f"<spaces xmlns='{G}'/>")
    ids.append(await say(alice, g, "after", alice))
    for _ in range(100):
        archived = [m for m in await bob2.archive() if (x := m.find(f"{{{G}}}entry")) is not None and x.get("seq")]
        seqs = [int(m.find(f"{{{G}}}entry").get("seq")) for m in archived]
        if ids[-1] in [m.get("id") for m in archived]:
            break
        await asyncio.sleep(0.3)
    assert [m.get("id") for m in archived[-4:]] == ids, "missing messages"
    assert seqs == list(range(seqs[0], seqs[0] + len(seqs))), seqs


async def test_restart_service(who, servers):
    """The groups and MLS groups survive a restart of their server"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    carol = await who("carol", "b.test").setup()
    g = await group_of(alice, bob)
    await bob.befriend(carol)
    id_ = await say(alice, g, "before", bob)
    await bob.change(g, f"<add jid='{carol.bare}'/>")  # leaves proposals pending
    await bob.entry(g, lambda e, m: m.find(f"{{{M}}}proposals") is not None)
    seq = int((await bob.state(g)).get("seq"))
    await alice.close()
    servers["a.test"].stop()
    servers["a.test"].start()
    await asyncio.sleep(2)
    for _ in range(20):
        try:
            assert int((await bob.state(g)).get("seq")) == seq
            break
        except Error:
            await asyncio.sleep(1)
    ep = await bob.commit(g)
    await carol.at_epoch(g, ep)
    await say(bob, g, "after", carol)


RUN = "<run xmlns='urn:test:tasks'/>"


async def test_restart_periodic(who, servers):
    """What runs every hour or day: expiry, dormant devices, repeated departures"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    laptop = await who("bob", "b.test", "laptop").setup(first=False)
    g = await group_of(alice, bob)
    await alice.change(g, f"<channel id='{channel_of(g).split('/')[1]}' expire='2'/>")
    dave = await who("dave", "b.test").setup()
    await alice.change(g, f"<add jid='{dave.bare}'/>")
    invited = asyncio.get_running_loop().time()
    assert (await dave.spaces())[0][g].get("status") == "invited"
    id_ = await say(alice, g, "gone soon", bob, laptop)
    await alice.change(g, f"<channel id='{channel_of(g).split('/')[1]}' expire='0'/>")  # the message expires all the same
    kept = await say(alice, g, "stays", bob)
    await laptop.close()
    await asyncio.sleep(4)
    alice.inbox.clear()
    await alice.iq("set", RUN, "a.test")
    await alice.iq("set", RUN, SERVICE)
    await bob.iq("set", RUN, "b.test")
    for d, to in ((alice, None), (alice, g), (bob, None)):
        old = [m for m in await d.archive(to=to) if m.get("id") == id_]
        assert len(old) == 1 and old[0].find(f"{{{M}}}encrypted") is None, f"not expired for {d.full} at {to}"
        assert [m for m in await d.archive(to=to) if m.get("id") == kept and m.find(f"{{{M}}}encrypted") is not None], "deleted too much"
        assert [m for m in await d.archive(to=to) if m.find(f"{{{M}}}commit") is not None], "commits have to stay"
    # The laptop has been away for too long
    devices = {d.get("id"): d.get("status") for d in (await bob.iq("get", f"<devices xmlns='{M}'/>"))[0]}
    assert devices == {bob.id: "active", laptop.id: "dormant"}, devices
    await alice.entry(g, lambda e, m: m.find(f"{{{M}}}proposals") is not None, "removal of the laptop")
    ep = await alice.commit(g)
    await bob.at_epoch(g, ep)
    assert len(alice.m("members", conv=g)["list"]) == 2
    # It comes back
    laptop.on_message.clear()
    await laptop.connect()
    await laptop.iq("get", f"<devices xmlns='{M}'/>")  # the resource does not tell which device it is
    await laptop.fails("forbidden", "set", laptop.registration(), app="inactive-device")
    for _ in range(2):
        assert (await laptop.returns())[laptop.id] == "dormant", "active before it has new KeyPackages"
    try:
        await laptop.rejoin(g)
        raise AssertionError("a dormant device joined")
    except Error as e:
        assert e.app == "inactive-device", e
    alice.inbox.clear()
    assert await laptop.publish(2, " replace='true'") == 2
    assert (await laptop.returns())[laptop.id] == "active"
    await alice.entry(g, lambda e, m: m.find(f"{{{M}}}proposals") is not None, "addition of the laptop")
    # It does not have to wait for somebody to commit that
    await laptop.rejoin(g)
    await alice.at_epoch(g, ep + 1)
    assert not laptop.follow_up, "addition of a device that has joined by itself"
    await say(laptop, g, "back again", alice)

    # The invitation has ended
    await asyncio.sleep(max(0, invited + 9.5 - asyncio.get_running_loop().time()))
    await dave.iq("set", RUN, "b.test")
    await dave.wait(lambda m: (x := m.find(f"{{{G}}}spaces/{{{G}}}space")) is not None and x.get("status") == "none", "end of the invitation")
    await dave.fails("item-not-found", "set", f"<accept xmlns='{G}' space='{g}'/>")

    # Leaving works while the group's server is down
    await alice.close()
    servers["a.test"].stop()
    await bob.iq("set", f"<leave xmlns='{G}' space='{g}'/>")
    assert g not in (await bob.spaces())[0]
    servers["a.test"].start()
    alice2 = who("alice", "a.test")
    alice2.accepting = False
    await alice2.connect()
    for _ in range(20):
        await bob.iq("set", RUN, "b.test")
        await asyncio.sleep(0.5)
        if (await alice2.state(g)).find("{*}member[@jid='%s']" % bob.bare) is None:
            return
    raise AssertionError("Bob is still a member")


# Channels

def cid(address):
    return address.split("/")[1]


def named(el, tag, **attrs):
    """The elements in an entry, change or state with this name and these attributes"""
    return [x for x in el.iter(f"{{{G}}}{tag}") if all((title(x) if k == "name" else x.get(k)) == v for k, v in attrs.items())]


def canonical(el):
    return ET.canonicalize(ET.tostring(el))


async def community(alice, *others, channels, policy=""):
    """A space with several channels, with the MLS groups for all of them. Returns the space and the addresses."""
    for o in others:
        await alice.befriend(o)
    r = (await alice.iq("set", f"<create xmlns='{G}' service='{SERVICE}'>{det("Club")}<policy {policy}/>{channels}"
                        + "".join(f"<member jid='{o.bare}'/>" for o in others) + "</create>"))[0]
    g, addresses = r.get("jid"), learn(r)
    for o in others:
        await o.entry(g, lambda e, m: named(e, "add", jid=o.bare), "own entry")
        await alice.entry(g, lambda e, m: named(e, "add", jid=o.bare))
    for conv in [g, *(a for a in addresses if a in harness.private_channels)]:
        await alice.start(conv)
        ep = await alice.commit(conv)
    for o in others:
        await listed(o, g, lambda s: len(s) > 1)
        await reaches(o, g)
    return g, addresses


async def reaches(device, conv, epoch=1):
    for _ in range(100):
        if (device.epoch(conv) or 0) >= epoch:
            return
        await asyncio.sleep(0.1)
    raise AssertionError(f"{device.full} is at {device.epoch(conv)} in {conv}: {device.problems}")


async def listed(device, g, test, what="entry in the list"):
    """Waits until the user's list of spaces is as expected, and returns the entry"""
    for _ in range(100):
        s = (await device.spaces())[0].get(g)
        if s is not None and test(s):
            return s
        await asyncio.sleep(0.1)
    raise AssertionError(f"{device.full}: no {what}: {ET.tostring(s).decode() if s is not None else None}")


async def private_channel(alice, g, name, *others):
    """Alice creates a private channel with others and its MLS group"""
    r = await alice.change(g, f"<new-channel private='true'>{det(name)}" + "".join(f"<account jid='{o.bare}'/>" for o in others) + "</new-channel>")
    c = r.find("{*}channel")
    p = f"{g}/{c.get('id')}"
    assert c.attrib == {"id": cid(p), "private": "true", "version": "1"}, c.attrib
    harness.private_channels.add(p)
    for d in (alice, *others):
        e, m = await d.entry(p, lambda e, m: named(e, "new-channel"), "new channel")
        assert m.get("from") == p and (e.get("log"), e.get("seq"), e.get("version")) == ("channel", "1", "1")
        assert {a.get("jid"): a.get("since") for a in named(e, "account")} == {x.bare: "1" for x in (alice, *others)}
        assert m.find(f"{{{SID}}}stanza-id[@by='{p}']") is not None
    await alice.start(p)
    if others:
        ep = await alice.commit(p)
        for o in others:
            await o.at_epoch(p, ep)
    return p


async def seqs_in(device, log, **query):
    """The numbers of the entries of one log in the user's own archive"""
    mine = [m for m in await device.archive(**query) if (e := m.find(f"{{{G}}}entry")) is not None and e.get("seq")]
    return [int(m.find(f"{{{G}}}entry").get("seq")) for m in mine if harness.mls_group_of(m.get("from")) == log]


def by_channel(address, since=""):
    return f"<field var='with'><value>{address}</value></field>"


async def test_channels(who, _):
    """Several open channels share a log and an MLS group"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "b.test").setup()
    # At least one channel has to be open, and IDs come from the space
    for bad in ("<channel private='true'/>", "<channel id='short'/>", "<channel name='readable'/>", "<channel><blocked jid='x@y'/></channel>", "<channel admit='member'/>"):
        await alice.fails("bad-request", "set", f"<create xmlns='{G}' service='{SERVICE}'>{bad}</create>")
    g, (news, play) = await community(alice, bob, channels=f"<channel send='admin'>{det('news')}</channel><channel>{det('play')}</channel>", policy="join='open'")
    e = (await alice.spaces())[0][g]
    assert e.get("type") == "space" and [(title(c), dict(c.attrib)) for c in sorted(e.findall("{*}channel"), key=title)] == [
        ("news", {"id": cid(news), "send": "admin"}), ("play", {"id": cid(play)})]
    assert canonical((await bob.spaces())[0][g]) == canonical(e)
    s = await bob.state(g)
    first = named(s, "channel", id=cid(news))[0]
    assert dict(first.attrib) == {"id": cid(news), "send": "admin", "expire": "0"} and title(first) == "news", first.attrib
    assert s.find("{*}policy").get("create-channels") == "admin"

    start = int(s.get("seq"))
    await say(bob, play, "in play", alice, bob)
    id_ = await say(alice, news, "in news", alice, bob)
    e, m = await bob.entry(news, lambda e, m: m.get("id") == id_)
    assert int(e.get("seq")) == start + 2 and e.get("log") is None and m.get("from") == news and m.find(f"{{{SID}}}stanza-id").get("by") == g
    mid, _x = bob.message(news, "not allowed")
    await refused(bob, mid, "forbidden")
    # The same id in another channel is another message
    await say(bob, play, "again", alice)
    data = alice.m("encrypt", conv=g, text=f"{play}|twin", aad=b64(bytes([1, len(id_)]) + id_.encode()))["data"]
    alice.message(play, "twin", id_=id_, data=data)
    e, _x = await bob.entry(play, lambda e, m: m.get("id") == id_)
    assert int(e.get("seq")) == start + 4
    # Not to the space itself, and changes not to a channel
    alice.w.write(f"<message type='groupchat' id='bare' to='{g}'><body>x</body></message>".encode())
    await refused(alice, "bare", "bad-request")
    await alice.fails("bad-request", "set", f"<change xmlns='{G}'>{det("X")}</change>", play)
    await alice.fails("bad-request", "get", f"<state xmlns='{G}'/>", play)
    await alice.fails("bad-request", "get", f"<state xmlns='{M}'/>", play)
    # The numbers belong to a log, so those of open channels are requested from the space
    await alice.fails("bad-request", "get", f"<positions xmlns='{SR}'/>", play)
    await alice.fails("item-not-found", "get", f"<positions xmlns='{SR}'/>", f"{g}/doesnotexist")

    # A new channel is one entry and no MLS operation. By default, only admins can create one.
    ep = alice.epoch(g)
    await bob.fails("forbidden", "set", f"<change xmlns='{G}'><new-channel/></change>", g)
    await alice.change(g, "<policy create-channels='member'/>")
    r = await bob.change(g, f"<new-channel>{det('mine')}</new-channel><new-channel id='secondch'>{det('second')}</new-channel>")
    await alice.fails("conflict", "set", f"<change xmlns='{G}'><new-channel id='secondch'/></change>", g)
    mine, second = [f"{g}/{c.get('id')}" for c in r.findall("{*}channel")]
    assert r.find("{*}channel").get("version") is None
    e, m = await alice.entry(g, lambda e, m: named(e, "new-channel", id=cid(mine)))
    assert m.get("from") == g and dict(named(e, "new-channel")[0].attrib) == {"id": cid(mine)} and title(named(e, "new-channel")[0]) == "mine" and e.get("version") == r.get("version")
    await say(alice, mine, "hello", bob)
    assert alice.epoch(g) == ep and bob.epoch(g) == ep
    await listed(bob, g, lambda s: len(named(s, "channel")) == 4)
    # but members can't change or delete channels
    for x in (f"<channel id='{cid(mine)}'>{det('x')}</channel>", f"<delete-channel id='{cid(mine)}'/>"):
        await bob.fails("forbidden", "set", f"<change xmlns='{G}'>{x}</change>", g)
    await alice.change(g, f"<channel id='{cid(mine)}' send='member'>{det('ours')}</channel>")
    e, _x = await bob.entry(g, lambda e, m: named(e, "channel", id=cid(mine)))
    assert dict(named(e, "channel")[0].attrib) == {"id": cid(mine)} and title(named(e, "channel")[0]) == "ours"
    await listed(bob, g, lambda s: named(s, "channel", name="ours"))
    await alice.fails("not-allowed", "set", f"<change xmlns='{G}'><channel id='{cid(mine)}' private='true'/></change>", g)
    await alice.fails("item-not-found", "set", f"<change xmlns='{G}'><channel id='doesnotexist'/></change>", g)

    # The archive of a single channel, in pages, forwards and backwards
    for i in range(5):
        await say(bob, play, f"p{i}", alice)
    whole = [m.get("id") for m in await alice.archive() if m.get("from") == play]
    assert len(whole) == 8, whole
    assert [m.get("id") for m in await alice.archive(by_channel(play))] == whole
    q = lambda rsm: alice.pages(by_channel(play), rsm)
    a, fin = await q("<max>3</max>")
    b, fin2 = await q(f"<max>3</max><after>{fin.find('.//{*}last').text}</after>")
    assert a + b == whole[:6] and fin[0].get("complete") is None
    c, fin = await q("<max>3</max><before/>")
    d, fin = await q(f"<max>10</max><before>{fin.find('.//{*}first').text}</before>")
    assert c == whole[-3:] and d == whole[:-3] and fin[0].get("complete") == "true", (c, d, whole)
    assert len([m for m in await alice.archive(by_channel(g)) if m.get("from") == play]) == 8

    # Carol joins the whole space at once
    p = (await carol.iq("get", f"<preview xmlns='{G}'/>", g))[0]
    assert p.get("channels") == "4"
    await carol.iq("set", f"<join xmlns='{G}' space='{g}'/>")
    await alice.entry(g, lambda e, m: named(e, "add", jid=carol.bare))
    await carol.at_epoch(g, await alice.commit(g))
    await listed(carol, g, lambda s: {title(c) for c in named(s, "channel")} == {"news", "play", "ours", "second"})
    await say(carol, second, "all channels", alice, bob)

    # Deleting a channel empties its messages without a gap
    old = await say(alice, second, "to be deleted", bob, carol)
    r = await alice.change(g, f"<delete-channel id='{cid(second)}'/>")
    assert r.find("{*}channel") is None
    await bob.entry(g, lambda e, m: named(e, "delete-channel", id=cid(second)))
    await listed(bob, g, lambda s: len(named(s, "channel")) == 3)
    archive = await alice.archive(to=g)
    gone = [m for m in archive if m.get("from") == second]
    assert len(gone) == 2 and all(m.find(f"{{{M}}}encrypted") is None and m.find(f"{{{G}}}entry").get("deleted") == "true" for m in gone)
    seqs = [int(m.find(f"{{{G}}}entry").get("seq")) for m in archive]
    assert seqs == list(range(1, len(seqs) + 1)) and old in [m.get("id") for m in gone]
    mid, _x = alice.message(second, "gone")
    await refused(alice, mid, "item-not-found")
    await alice.change(g, f"<delete-channel id='{cid(mine)}'/><delete-channel id='{cid(news)}'/>")
    await alice.fails("not-allowed", "set", f"<change xmlns='{G}'><delete-channel id='{cid(play)}'/></change>", g)
    assert await seqs_in(bob, g) == list(range((await seqs_in(bob, g))[0], int((await bob.state(g)).get("seq")) + 1))


async def test_private_channel(who, _):
    """A private channel has its own log and MLS group, and others can't tell that it exists"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    carol, dave = await who("carol", "b.test").setup(), await who("dave", "a.test").setup()
    g = await group_of(alice, bob, carol, dave, policy="type='space'")
    before = (await alice.state(g)).get("version")
    p = await private_channel(alice, g, "surprise", bob)
    assert (await alice.state(g)).get("version") == before
    await listed(bob, g, lambda s: named(s, "channel", id=cid(p), private="true", name="surprise"))
    id_ = await say(bob, p, "for Carol", alice, bob)
    e, m = await alice.entry(p, lambda e, m: m.get("id") == id_)
    assert (m.get("from"), e.get("log"), e.get("seq")) == (p, "channel", "3") and m.find(f"{{{SID}}}stanza-id").get("by") == p

    # Carol gets the same answer as for a channel that doesn't exist, whatever she asks
    none = f"{g}/{'x' * 12}"
    requests = [("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>"), ("get", f"<state xmlns='{G}'/>"), ("get", f"<positions xmlns='{SR}'/>"),
                ("get", f"<state xmlns='{M}'/>"), ("get", f"<parameters xmlns='{M}'/>"), ("set", f"<commit xmlns='{M}' epoch='1'/>"), ("set", f"<reset xmlns='{M}' group-id='AAAA'/>"),
                ("get", f"<query xmlns='{MAM}'/>"), ("set", f"<query xmlns='{MAM}'/>"), ("get", f"<call xmlns='{C}'/>"), ("set", f"<join xmlns='{C}'/>"),
                ("set", f"<change xmlns='{G}'><new-link/></change>"), ("set", "<moderate xmlns='urn:xmpp:message-moderate:1' id='x'/>"), ("get", "<nonsense xmlns='x:y'/>")]

    async def answer(xml, type_, to):
        try:
            return ET.tostring((await carol.iq(type_, xml, to)))
        except Error as e:
            return (e.type, str(e))
    for type_, xml in requests:
        a, b = await answer(xml, type_, p), await answer(xml, type_, none)
        assert a == b and "item-not-found" in str(a), (xml, a, b)
    for name in ("channel", "delete-channel"):
        await carol.fails("item-not-found", "set", f"<change xmlns='{G}'><{name} id='{cid(p)}'/></change>", g)
    for name in ("admit", "exclude", "channel-ban", "channel-unban", "block-posting", "allow-posting"):
        for jid in (carol.bare, bob.bare):
            await carol.fails("item-not-found", "set", f"<change xmlns='{G}'><{name} channel='{cid(p)}' jid='{jid}'/></change>", g)
    for type_, content in (("groupchat", "<body>x</body>"), ("chat", "<body>x</body>"), ("groupchat", f"<position xmlns='{G}' displayed='1'/>")):
        texts = []
        for to in (p, none):
            carol.w.write(f"<message type='{type_}' id='m' to='{to}'>{content}</message>".encode())
            m = await carol.wait(error_for("m"), "error")
            texts.append(ET.tostring(m.find("{*}error")))
        assert texts[0] == texts[1] and b"item-not-found" in texts[0]
    assert cid(p) not in ET.tostring(await carol.state(g)).decode() and cid(p) not in ET.tostring((await carol.spaces())[1]).decode()

    # Only admins can admit by default. The entry has the proposals and the whole channel.
    await bob.fails("forbidden", "set", f"<change xmlns='{G}'><admit channel='{cid(p)}' jid='{carol.bare}'/></change>", g)
    await alice.fails("item-not-found", "set", f"<change xmlns='{G}'><admit channel='{cid(p)}' jid='nobody@a.test'/></change>", g)
    await alice.fails("not-allowed", "set", f"<change xmlns='{G}'><admit channel='{cid(channel_of(g))}' jid='{carol.bare}'/></change>", g)
    r = await alice.change(g, f"<admit channel='{cid(p)}' jid='{carol.bare}'/>")
    assert r.get("version") == before and dict(r[0].attrib) == {"id": cid(p), "private": "true", "version": "4"}, ET.tostring(r)
    for d in (bob, carol):
        e, m = await d.entry(p, lambda e, m: named(e, "admit", jid=carol.bare))
        assert e.get("seq") == "4" and len(m.findall(f"{{{M}}}proposals/{{{M}}}proposal")) == 1
        full = named(e, "channel")[0]
        assert {a.get("jid"): a.get("since") for a in named(full, "account")} == {alice.bare: "1", bob.bare: "1", carol.bare: "4"} and title(full) == "surprise"
    ep = await alice.commit(p)
    await carol.at_epoch(p, ep)
    await say(carol, p, "found out", alice, bob)
    await listed(carol, g, lambda s: named(s, "channel", id=cid(p)))
    assert await seqs_in(carol, p) == [4, 5, 6]
    assert [int(m.find(f"{{{G}}}entry").get("seq")) for m in await carol.archive(to=p)] == [4, 5, 6]
    s = await bob.state(p)
    assert len(s) == 1 and (s[0].get("version"), s[0].get("seq"), s[0].get("admit")) == ("4", "6", "admin")

    # A new device is proposed in both MLS groups
    laptop = await who("carol", "b.test", "laptop").setup(first=False)
    for conv in (g, p):
        await alice.entry(conv, lambda e, m: m.find(f"{{{M}}}proposals") is not None and named(e, "change") == [], "proposals in " + conv)
        await laptop.at_epoch(conv, await alice.commit(conv))
    await say(laptop, p, "from the laptop", bob, carol)

    # Members can admit others if the channel allows it
    await alice.change(g, f"<channel id='{cid(p)}' admit='member'>{det('party')}</channel>")
    await listed(bob, g, lambda s: named(s, "channel", id=cid(p), name="party", admit="member"))
    await bob.change(g, f"<admit channel='{cid(p)}' jid='{dave.bare}'/>")
    await dave.entry(p, lambda e, m: named(e, "admit", jid=dave.bare))
    await dave.at_epoch(p, await bob.commit(p))
    # Dave leaves the channel, but stays in the space
    await dave.change(g, f"<exclude channel='{cid(p)}' jid='{dave.bare}'/>")
    await listed(dave, g, lambda s: len(named(s, "channel")) == 1)
    mid, _x = dave.message(p, "still here?")
    await refused(dave, mid, "item-not-found")
    e, m = await bob.entry(p, lambda e, m: named(e, "exclude", jid=dave.bare))
    assert e.get("actor") == dave.bare and m.find(f"{{{M}}}proposals") is not None
    await alice.at_epoch(p, bob.epoch(p))
    await alice.commit(p)
    await say(dave, g, "I am still here", alice)

    # Bob becomes an admin and Alice creates a channel without him. He knows it, but can't read it.
    await alice.change(g, f"<role jid='{bob.bare}' role='admin'/>")
    q = await private_channel(alice, g, "board", carol)
    e, m = await bob.entry(g, lambda e, m: named(e, "channel", id=cid(q)), "notice for admins")
    assert m.get("from") == g and e.get("seq") is None and len(named(e, "account")) == 2
    el = named(await bob.state(g), "channel", id=cid(q))[0]
    assert el.get("seq") is None and el.get("version") == "1" and title(el) == "board"
    assert named(await alice.state(g), "channel", id=cid(q))[0].get("seq") is not None
    assert not named((await bob.spaces())[0][g], "channel", id=cid(q)), "in the list of an admin who can't read it"
    assert title((await bob.state(q))[0]) == "board"
    for xml in (f"<state xmlns='{M}'/>", f"<positions xmlns='{SR}'/>"):
        await bob.fails("item-not-found", "get", xml, q)
    await bob.fails("item-not-found", "set", f"<query xmlns='{MAM}'/>", q)
    mid, _x = bob.message(p, "x", data="AAAA")
    await refused(bob, mid, "bad-request")
    bob.w.write(f"<message type='groupchat' id='out' to='{q}'><body>x</body></message>".encode())
    await refused(bob, "out", "item-not-found")
    # He admits himself, and everybody sees it
    await bob.change(g, f"<admit channel='{cid(q)}' jid='{bob.bare}'/>")
    e, _x = await carol.entry(q, lambda e, m: named(e, "admit", jid=bob.bare))
    assert e.get("actor") == bob.bare
    await bob.at_epoch(q, await alice.commit(q))

    # Carol is removed from the space, and thereby from both channels
    data = {c: carol.m("encrypt", conv=c, text=f"{c}|x", aad="AAAA")["data"] for c in (p, q)}
    early = alice.m("encrypt", conv=g, text="x", aad="AAAA")["data"]
    carol.inbox.clear()
    r = await alice.change(g, f"<remove jid='{carol.bare}'/>")
    assert {c.get("id") for c in r.findall("{*}channel")} == {cid(p), cid(q)}
    for conv, name in ((g, "remove"), (p, "exclude"), (q, "exclude")):
        e, m = await bob.entry(conv, lambda e, m: named(e, name, jid=carol.bare))
        assert len(m.findall(f"{{{M}}}proposals/{{{M}}}proposal")) == 2 and m.get("from") == conv, conv
    await carol.wait(lambda m: any(x.get("status") == "none" for x in m.iter(f"{{{G}}}space")), "end of the membership")
    assert not any(harness.mls_group_of(m.get("from")).startswith(g) for m in carol.inbox if m.get("from")), "entries after the removal"
    for conv in (p, q):
        carol.message(conv, "x", id_="late", data=data[conv])
        await refused(carol, "late", "item-not-found")
        # Each MLS group waits for its own commit only
        await bob.at_epoch(conv, await alice.commit(conv))
        await say(bob, conv, "without Carol", alice)
    mid, _x = alice.message(g, "not yet", data=early)
    await refused(alice, mid, "conflict", "proposals-pending")
    await bob.at_epoch(g, await alice.commit(g))
    assert "without Carol" not in carol.plain.values()

    # A deleted private channel makes no entry
    await alice.change(g, f"<exclude channel='{cid(q)}' jid='{bob.bare}'/>")
    before = (await alice.state(g)).get("seq")
    await alice.change(g, f"<delete-channel id='{cid(q)}'/>")
    await bob.entry(g, lambda e, m: named(e, "delete-channel", id=cid(q)) and e.get("seq") is None, "notice for admins")
    await listed(alice, g, lambda s: not named(s, "channel", id=cid(q)))
    await alice.fails("item-not-found", "get", f"<state xmlns='{G}'/>", q)
    assert (await alice.state(g)).get("seq") == before
    # nor does one that loses its last reader
    await alice.change(g, f"<exclude channel='{cid(p)}' jid='{bob.bare}'/>")
    r = await alice.change(g, f"<exclude channel='{cid(p)}' jid='{alice.bare}'/>")
    assert r.find("{*}channel") is None
    await alice.fails("item-not-found", "get", f"<state xmlns='{G}'/>", p)
    assert len(named(await alice.state(g), "channel")) == 1


async def test_channel_ban(who, _):
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    carol, dave = await who("carol", "b.test").setup(), await who("dave", "a.test").setup()
    g = await group_of(alice, bob, carol, dave, policy="type='space'")
    p = await private_channel(alice, g, "secret", bob, carol)
    x = lambda name, d, c=p: f"<{name} channel='{cid(c)}' jid='{d.bare}'/>"
    change = lambda xml: f"<change xmlns='{G}'>{xml}</change>"
    await alice.change(g, f"<channel id='{cid(p)}' admit='member'/>")
    await bob.fails("forbidden", "set", change(x("channel-ban", carol)), g)
    await alice.fails("not-allowed", "set", change(x("channel-ban", carol, channel_of(g))), g)
    await alice.fails("not-allowed", "set", change(x("channel-ban", alice)), g)

    r = await alice.change(g, x("channel-ban", carol))
    assert r[0].get("version") == "4", ET.tostring(r)
    # The channel only learns of an exclusion
    e, m = await bob.entry(p, lambda e, m: named(e, "exclude", jid=carol.bare))
    assert b"banned" not in ET.tostring(m) and not named(m, "channel-ban") and m.find(f"{{{M}}}proposals") is not None
    e, m = await alice.entry(g, lambda e, m: named(e, "banned", jid=carol.bare), "notice for admins")
    assert e.get("seq") is None and m.get("from") == g and len(named(e, "account")) == 2
    await listed(carol, g, lambda s: len(named(s, "channel")) == 1)
    assert named(await alice.state(g), "banned", jid=carol.bare) and not named(await bob.state(g), "banned") and not named(await bob.state(p), "banned")
    await bob.at_epoch(p, await alice.commit(p))
    await say(carol, g, "still in the space", alice)

    # Nobody can admit her
    await alice.fails("conflict", "set", change(x("admit", carol)), g)
    await bob.fails("forbidden", "set", change(x("admit", carol)), g)
    await carol.fails("item-not-found", "set", change(x("admit", carol)), g)
    # A repeated ban is no change. Dave was never in the channel, so it makes no entry.
    seq = (await alice.state(p))[0].get("seq")
    dave.inbox.clear()
    await alice.change(g, x("channel-ban", carol) + x("channel-ban", dave))
    assert (await alice.state(p))[0].get("seq") == seq
    await alice.entry(g, lambda e, m: named(e, "banned", jid=dave.bare))
    await asyncio.sleep(0.3)
    assert not dave.inbox, [ET.tostring(m) for m in dave.inbox]
    # When somebody is admitted, the audience still does not learn of the bans
    await alice.change(g, x("channel-unban", dave) + x("admit", dave))
    e, m = await bob.entry(p, lambda e, m: named(e, "admit", jid=dave.bare))
    assert b"banned" not in ET.tostring(m) and len(named(e, "account")) == 3
    await dave.at_epoch(p, await alice.commit(p))

    # The ban survives leaving and returning, and the role of an admin
    await carol.iq("set", f"<leave xmlns='{G}' space='{g}'/>")
    await alice.entry(g, lambda e, m: named(e, "remove", jid=carol.bare))
    await alice.commit(g)
    await alice.change(g, f"<add jid='{carol.bare}'/>")
    await alice.entry(g, lambda e, m: named(e, "add", jid=carol.bare))
    await carol.at_epoch(g, await alice.commit(g))
    await alice.fails("conflict", "set", change(x("admit", carol)), g)
    await alice.change(g, f"<role jid='{carol.bare}' role='admin'/><role jid='{bob.bare}' role='admin'/>")
    await carol.fails("conflict", "set", change(x("admit", carol)), g)
    # Admins can neither lift the ban of an admin nor ban one, the owner can
    await carol.fails("forbidden", "set", change(x("channel-unban", carol)), g)
    await bob.fails("forbidden", "set", change(x("channel-unban", carol)), g)
    await carol.fails("forbidden", "set", change(x("channel-ban", bob)), g)
    await alice.change(g, x("channel-unban", carol))
    await alice.change(g, x("channel-ban", carol))
    # An owner is not banned
    await alice.change(g, f"<role jid='{carol.bare}' role='owner'/>")
    assert not named(await alice.state(g), "banned")
    await carol.change(g, x("admit", carol))
    await carol.at_epoch(p, await alice.commit(p))
    await say(carol, p, "back", bob, dave)


async def test_posting_block(who, _):
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "b.test").setup()
    g, (one, two) = await community(alice, bob, carol, channels=f"<channel>{det('one')}</channel><channel>{det('two')}</channel>")
    p = await private_channel(alice, g, "private", bob)
    x = lambda name, d, c: f"<{name} channel='{cid(c)}' jid='{d.bare}'/>"
    change = lambda xml: f"<change xmlns='{G}'>{xml}</change>"
    await bob.fails("forbidden", "set", change(x("block-posting", carol, one)), g)
    await alice.fails("not-allowed", "set", change(x("block-posting", alice, one)), g)
    await alice.fails("item-not-found", "set", change(x("block-posting", carol, p)), g)
    await alice.fails("bad-request", "set", change(f"<channel id='{cid(one)}'><blocked jid='{bob.bare}'/></channel>"), g)

    await alice.change(g, x("block-posting", bob, one) + x("block-posting", bob, p))
    for conv, c in ((g, one), (p, p)):
        e, m = await bob.entry(conv, lambda e, m: named(e, "block-posting", jid=bob.bare, channel=cid(c)))
        assert m.get("from") == conv and e.get("version") == e.get("seq") and m.find(f"{{{M}}}proposals") is None
    for hint in ("store", "no-store"):
        for c in (one, p):
            mid, _x = bob.message(c, "blocked", hint=hint)
            await refused(bob, mid, "forbidden")
    await say(bob, two, "elsewhere", alice, carol)
    await say(alice, one, "readable", bob)
    assert [c.get("id") for c in named(await carol.state(g), "channel") if named(c, "blocked", jid=bob.bare)] == [cid(one)]
    assert named(await bob.state(p), "blocked", jid=bob.bare)
    # Commits still work
    await alice.at_epoch(g, await bob.commit(g))
    await carol.at_epoch(g, bob.epoch(g))
    # Nothing new, no entry
    v = (await alice.state(g)).get("version")
    assert (await alice.change(g, x("block-posting", bob, one))).get("version") == v

    # Leaving and returning does not help
    await bob.iq("set", f"<leave xmlns='{G}' space='{g}'/>")
    await alice.entry(g, lambda e, m: named(e, "remove", jid=bob.bare))
    assert not named(await alice.state(g), "blocked"), "shows a block of somebody who has left"
    await alice.commit(g)
    await alice.commit(p)
    await alice.change(g, f"<add jid='{bob.bare}'/>")
    e, _x = await carol.entry(g, lambda e, m: named(e, "add", jid=bob.bare))
    assert [b.get("channel") for b in named(e, "block-posting", jid=bob.bare)] == [cid(one)]
    await bob.at_epoch(g, await alice.commit(g))
    await alice.change(g, x("admit", bob, p))
    e, _x = await alice.entry(p, lambda e, m: named(e, "admit", jid=bob.bare))
    assert [b.get("channel") for b in named(e, "block-posting", jid=bob.bare)] == [cid(p)] and named(named(e, "channel")[0], "blocked", jid=bob.bare)
    await bob.at_epoch(p, await alice.commit(p))
    for c in (one, p):
        mid, _x = bob.message(c, "blocked")
        await refused(bob, mid, "forbidden")

    await alice.change(g, x("allow-posting", bob, p))
    await say(bob, p, "allowed again", alice)
    # An admin is not blocked, also after losing that role
    await alice.change(g, f"<role jid='{bob.bare}' role='admin'/>")
    e, _x = await bob.entry(g, lambda e, m: named(e, "role", jid=bob.bare))
    assert len(e.find("{*}change")) == 1
    await say(bob, one, "as an admin", carol)
    await alice.change(g, f"<role jid='{bob.bare}' role='member'/>")
    await say(bob, one, "as a member", carol)


async def test_restart_channels(who, servers):
    """Private channels survive a restart, and gaps in their logs are filled"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "b.test").setup()
    g = await group_of(alice, bob, carol, policy="type='space'")
    p = await private_channel(alice, g, "one", bob)
    q = await private_channel(alice, g, "two", bob, carol)
    await say(alice, p, "before", bob)
    await alice.change(g, f"<admit channel='{cid(p)}' jid='{carol.bare}'/>")  # leaves proposals pending
    await bob.entry(p, lambda e, m: named(e, "admit"))
    await alice.change(g, f"<remove jid='{carol.bare}'/>")  # is in all three logs
    await bob.entry(q, lambda e, m: named(e, "exclude", jid=carol.bare))
    await asyncio.sleep(0.5)  # until everybody has confirmed that, which is stored as well
    await alice.change(g, f"<channel id='{cid(p)}'>{det('x')}</channel><channel id='{cid(q)}'>{det('y')}</channel>")
    before = canonical(await alice.state(g))
    await alice.close()
    servers["a.test"].stop()
    # As after a crash between storing the state and the entries
    lost = servers["a.test"].drop_last_entries([f"{g.split('@')[0]}/{cid(p)}", f"{g.split('@')[0]}/{cid(q)}"])
    servers["a.test"].start()
    alice.inbox.clear()
    await alice.connect()
    await alice.returns()
    await alice.spaces()
    assert canonical(await alice.state(g)) == before
    if lost:
        for conv in (p, q):
            kept = [m for m in await alice.archive(to=conv) if m.find(f"{{{G}}}entry").get("version") and named(m, "channel", id=cid(conv)) and not named(m, "account")]
            assert len(kept) == 1, "the entry was not restored"
    for conv in (g, p, q):
        ep = await alice.commit(conv)
        # p had the addition pending as well, so the commit has a consequence
        if alice.follow_up:
            ep = await alice.commit(conv)
        await bob.at_epoch(conv, ep)
        await say(bob, conv, "after", alice)

    # Bob's server is down while things happen in one channel, another is deleted, and a new one is made
    await bob.close()
    servers["b.test"].stop()
    ids = [await say(alice, p, f"missed {i}", alice) for i in range(3)]
    await alice.change(g, f"<channel id='{cid(p)}'>{det('renamed')}</channel><delete-channel id='{cid(q)}'/>")
    r = await alice.change(g, f"<new-channel private='true'>{det('new')}<account jid='{bob.bare}'/></new-channel>")
    new = f"{g}/{r[0].get('id')}"
    harness.private_channels.add(new)
    servers["b.test"].start()
    bob2 = who("bob", "b.test")
    bob2.accepting = False
    await bob2.connect()
    # The server looks for what it has missed by itself after the start
    s = await listed(bob2, g, lambda s: {title(c) for c in named(s, "channel")} == {None, "renamed", "new"}, "right channels")
    last = int((await alice.state(p))[0].get("seq"))
    for _ in range(50):
        seqs = await seqs_in(bob2, p)
        if seqs[-1] == last:
            break
        await asyncio.sleep(0.2)
    assert seqs == list(range(1, last + 1)), seqs
    assert set(ids) <= {m.get("id") for m in await bob2.archive(by_channel(p))}
    assert await seqs_in(bob2, new) == [1]
    # What is told is repeated until it is confirmed
    await alice.iq("set", RUN, SERVICE)
    await listed(bob2, g, lambda s: len(named(s, "channel")) == 3)


# Calls

def in_call(el):
    return {p.get("session"): p for p in el.iter(f"{{{C}}}participant")}


async def news_of(client, group, what, session, timeout=15):
    m = await client.wait(lambda m: m.get("from") == channel_of(group) and any(x.get("session") == session for x in m.iterfind(f"{{{C}}}participants/{{{C}}}{what}")), f"{what} {session}", timeout)
    assert m.find(f"{{{G}}}entry").get("seq") is None and m.find(f"{{{HINTS}}}no-store") is not None
    return next(x for x in m.iterfind(f"{{{C}}}participants/{{{C}}}{what}") if x.get("session") == session)


async def test_calls(who, _):
    """Start, join from another server, decline, limits, leave, end"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "b.test").setup()
    bob2, dave = await who("bob", "b.test", "laptop").setup(first=False), await who("dave", "a.test").setup()
    g = await group_of(alice, bob, carol, dave)
    assert GC in [f.get("var") for f in (await alice.iq("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", channel_of(g))).iter("{http://jabber.org/protocol/disco#info}feature")]
    assert (await bob.iq("get", f"<call xmlns='{C}'/>", channel_of(g)))[0].get("id") is None
    before = int((await alice.state(g)).get("seq"))
    version = (await alice.state(g)).get("version")

    # The device has to be in the MLS group, and the values have to be valid
    await alice.fails("forbidden", "set", f"<join xmlns='{C}' device='{'0' * 32}' session='{'1' * 32}'/>", channel_of(g), "not-in-mls-group")
    await alice.fails("forbidden", "set", f"<join xmlns='{C}' device='{bob.id}' session='{'1' * 32}'/>", channel_of(g), "not-in-mls-group")
    await alice.fails("bad-request", "set", f"<join xmlns='{C}' device='{alice.id}' session='x'/>", channel_of(g))
    await alice.fails("item-not-found", "set", f"<join xmlns='{C}' device='{alice.id}' session='{'1' * 32}' call='{'2' * 32}'/>", channel_of(g))

    a, r = await alice.join_call(g, attr=" ring='true' media='video'")
    call = r.find("{*}call").get("id")
    lk = r.find("{*}livekit")
    claims = harness.token_claims(lk.get("token"))
    assert claims["sub"] == a and claims["video"]["room"] == call and claims["video"]["canPublish"] is True and claims["exp"] - claims["nbf"] == 300
    assert claims["video"].get("roomAdmin") is None and claims["video"]["canPublishData"] is False
    assert alice.bare not in str(claims) and r.get("lease") == "4"
    for d in (alice, bob, bob2, carol):
        e, m = await d.entry(g, lambda e, m: m.find(f"{{{C}}}started") is not None, "start of the call")
        x = m.find(f"{{{C}}}started")
        assert (x.get("call"), x.get("ring"), x.get("media"), e.get("actor"), int(e.get("seq"))) == (call, "true", "video", alice.bare, before + 1)
        assert e.get("version") is None
    p = await news_of(bob, g, "participant", a)
    assert p.get("jid") == alice.bare and p.get("device") == alice.id

    # Bob declines on one device, only his own devices learn of it
    await bob.iq("set", f"<decline xmlns='{C}' call='{call}'/>", channel_of(g))
    for d in (bob, bob2):
        await d.wait(lambda m: m.find(f"{{{GC}}}declined[@call='{call}']") is not None, "decline")
    assert not any(m.find(f"{{{GC}}}declined") is not None for m in alice.inbox + carol.inbox)

    # and joins with the other one after all
    b, r = await bob2.join_call(g, attr=f" call='{call}'")
    assert set(in_call(r)) == {a, b}
    await news_of(alice, g, "participant", b)
    assert set(in_call((await carol.iq("get", f"<call xmlns='{C}'/>", channel_of(g)))[0])) == {a, b}
    # A session belongs to one device
    await carol.fails("conflict", "set", f"<join xmlns='{C}' device='{carol.id}' session='{b}'/>", channel_of(g))
    await carol.fails("item-not-found", "set", f"<leave xmlns='{C}' call='{call}' session='{b}'/>", channel_of(g))
    c, _r = await carol.join_call(g)
    await dave.fails("resource-constraint", "set", f"<join xmlns='{C}' device='{dave.id}' session='{'3' * 32}'/>", channel_of(g))
    # One device of each account. A move works in a full call, and takes one message.
    e = await bob.fails("conflict", "set", f"<join xmlns='{C}' device='{bob.id}' session='{'3' * 32}'/>", channel_of(g), "joined-elsewhere")
    assert e.element.find(f"{{{C}}}joined-elsewhere") is not None
    moved, r = await bob.join_call(g, attr=f" call='{call}' move='true'")
    assert set(in_call(r)) == {a, c, moved}
    m = await alice.wait(lambda m: m.find(f"{{{C}}}participants/{{{C}}}participant[@session='{moved}']") is not None, "move")
    assert m.find(f"{{{C}}}participants/{{{C}}}left").get("session") == b
    await harness.livekit.asked("RemoveParticipant", room=call, identity=b)
    await bob2.fails("conflict", "set", f"<join xmlns='{C}' device='{bob2.id}' session='{b}' call='{call}'/>", channel_of(g), "joined-elsewhere")
    # The same device with a new session needs no 'move'
    again, _ = await bob.join_call(g)
    b, r = await bob2.join_call(g, attr=" move='1'")
    assert set(in_call(r)) == {a, b, c}
    await harness.livekit.asked("RemoveParticipant", room=call, identity=again)

    # Carol does not renew and is dropped, the others do
    async def renew():
        for _ in range(8):
            await asyncio.sleep(1)
            for d, s in ((alice, a), (bob2, b)):
                await d.join_call(g, s, f" call='{call}'")
    t = asyncio.create_task(renew())
    left = await news_of(alice, g, "left", c)
    assert left.get("jid") == carol.bare
    q = await harness.livekit.asked("RemoveParticipant", room=call, identity=c)
    assert q[2]["video"] == {"roomAdmin": True, "room": call}
    await t
    assert set(in_call((await carol.iq("get", f"<call xmlns='{C}'/>", channel_of(g)))[0])) == {a, b}
    await carol.fails("conflict", "set", f"<join xmlns='{C}' device='{carol.id}' session='{c}'/>", channel_of(g))

    # The call ends with the last participant
    await bob2.iq("set", f"<leave xmlns='{C}' call='{call}' session='{b}'/>", channel_of(g))
    await news_of(alice, g, "left", b)
    await bob.fails("forbidden", "set", f"<end xmlns='{GC}' call='{call}'/>", channel_of(g))
    await alice.iq("set", f"<leave xmlns='{C}' call='{call}' session='{a}'/>", channel_of(g))
    for d in (alice, bob):
        e, m = await d.entry(g, lambda e, m: m.find(f"{{{C}}}ended") is not None, "end of the call")
        assert int(e.get("seq")) == before + 2 and e.get("actor") is None and 7 <= int(m.find(f"{{{C}}}ended").get("duration")) < 40
    await harness.livekit.asked("DeleteRoom", room=call)
    assert (await alice.state(g)).get("version") == version

    # A second call has another ID; an admin ends it for all
    b, r = await bob.join_call(g)
    call2 = r.find("{*}call").get("id")
    assert call2 != call
    await alice.fails("item-not-found", "set", f"<end xmlns='{GC}' call='{call}'/>", channel_of(g))
    await alice.iq("set", f"<end xmlns='{GC}' call='{call2}'/>", channel_of(g))
    e, m = await bob.entry(g, lambda e, m: m.find(f"{{{C}}}ended[@call='{call2}']") is not None, "end")
    assert e.get("actor") == alice.bare
    await bob.fails("item-not-found", "set", f"<join xmlns='{C}' device='{bob.id}' session='{b}' call='{call2}'/>", channel_of(g))
    # Both calls are in the archive
    assert len([1 for m in await carol.archive() if m.find(f"{{{C}}}started") is not None]) == 2


async def test_calls_membership(who, _):
    """Removal, change of rights, removed device, deleted group"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "b.test").setup()
    dave = await who("dave", "a.test").setup()
    g = await group_of(alice, bob, carol)
    await alice.change(g, f"<channel id='{channel_of(g).split('/')[1]}' send='admin'/>")
    for who_ in (dave,):
        await who_.fails("item-not-found", "get", f"<call xmlns='{C}'/>", channel_of(g))
        await who_.fails("item-not-found", "set", f"<join xmlns='{C}' device='{who_.id}' session='{'1' * 32}'/>", channel_of(g))
    # In an announcement group, members can listen but not start
    await bob.fails("forbidden", "set", f"<join xmlns='{C}' device='{bob.id}' session='{'1' * 32}'/>", channel_of(g))
    a, r = await alice.join_call(g)
    call = r.find("{*}call").get("id")
    b, r = await bob.join_call(g)
    assert harness.token_claims(r.find("{*}livekit").get("token"))["video"]["canPublish"] is False
    c, r = await carol.join_call(g)

    async def renew():
        while True:
            await asyncio.sleep(1)
            for d, s in ((alice, a), (bob, b)):
                await d.join_call(g, s)
    t = asyncio.create_task(renew())
    try:
        await alice.change(g, f"<role jid='{bob.bare}' role='admin'/>")
        q = await harness.livekit.asked("UpdateParticipant", room=call, identity=b)
        assert q[1]["permission"]["canPublish"] is True
        # Carol is removed: she leaves the call before anybody has committed
        await alice.change(g, f"<remove jid='{carol.bare}'/>")
        await news_of(bob, g, "left", c, 2)
        await harness.livekit.asked("RemoveParticipant", room=call, identity=c)
        await carol.fails("item-not-found", "set", f"<join xmlns='{C}' device='{carol.id}' session='{'5' * 32}'/>", channel_of(g))
        ep = await alice.commit(g)
        await bob.at_epoch(g, ep)
        # Bob's device is removed from his account
        t.cancel()
        bob2 = await who("bob", "b.test", "laptop").setup(first=False)
        await bob2.iq("set", f"<remove-device xmlns='{M}' device='{bob.id}'/>")
        await news_of(alice, g, "left", b, 4)
        await bob.fails("forbidden", "set", f"<join xmlns='{C}' device='{bob.id}' session='{'6' * 32}'/>", channel_of(g), "not-in-mls-group")
        await alice.change(g, "<delete/>")
        await harness.livekit.asked("DeleteRoom", room=call)
    finally:
        t.cancel()


async def test_calls_reset(who, _):
    """A call goes on after a reset of the MLS group, also for a device that is not added to the new one"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    # Without KeyPackages, Carol can only join by herself
    carol = await who("carol", "b.test").setup(packages=0)
    bob2 = await who("bob", "b.test", "laptop").setup(first=False)
    g = await group_of(alice, bob)
    await alice.befriend(carol)
    await alice.change(g, f"<add jid='{carol.bare}'/>")
    await carol.entry(g, lambda e, m: any(x.get("jid") == carol.bare for x in e.iter(f"{{{G}}}add")), "own entry")
    await carol.rejoin(g)
    await alice.at_epoch(g, carol.epoch(g))
    a, r = await alice.join_call(g)
    b, _r = await bob.join_call(g)
    c, _r = await carol.join_call(g)
    attr = f" call='{r.find('{*}call').get('id')}'"

    async def renew(*sessions):
        for d, s in sessions:
            _, r = await d.join_call(g, s, attr)
            assert set(in_call(r)) == {s for _, s in sessions}
    await alice.iq("set", f"<reset xmlns='{M}' group-id='{alice.group_id(g)}'/>", g)
    await renew((alice, a), (bob, b), (carol, c))
    await carol.fails("item-not-found", "set", f"<join xmlns='{C}' device='{carol.id}' session='{'7' * 32}'/>", channel_of(g))
    # A device that its account removes now gets no Remove in the new group, but has to go as well
    await bob2.iq("set", f"<remove-device xmlns='{M}' device='{bob.id}'/>")
    await alice.start(g)
    await alice.commit(g)
    await news_of(alice, g, "left", b, 3)
    await renew((alice, a), (carol, c))
    await carol.fails("forbidden", "set", f"<join xmlns='{C}' device='{carol.id}' session='{'7' * 32}'/>", channel_of(g), "not-in-mls-group")
    await carol.rejoin(g)
    await alice.at_epoch(g, carol.epoch(g))
    await renew((alice, a), (carol, c))
    # From now on, a Remove counts again
    await alice.change(g, f"<remove jid='{carol.bare}'/>")
    await news_of(alice, g, "left", c, 2)


async def test_calls_channels(who, _):
    """Calls in two channels at once, a posting block during a call, and the end of a channel"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "b.test").setup()
    g, (one, two) = await community(alice, bob, carol, channels=f"<channel>{det('one')}</channel><channel>{det('two')}</channel>")
    p = await private_channel(alice, g, "private", bob)
    x = lambda name, d, c: f"<{name} channel='{cid(c)}' jid='{d.bare}'/>"
    sessions, ids = {}, {}
    for d, c in ((alice, one), (bob, one), (carol, two), (alice, p), (bob, p)):
        sessions[d, c], r = await d.join_call(c)
        ids.setdefault(c, r.find("{*}call").get("id"))
        assert r.find("{*}call").get("id") == ids[c]
    assert len(set(ids.values())) == 3
    e, m = await bob.entry(p, lambda e, m: m.find(f"{{{C}}}started") is not None)
    assert m.get("from") == p and e.get("log") == "channel"
    e, m = await carol.entry(two, lambda e, m: m.find(f"{{{C}}}started") is not None)
    assert e.get("log") is None
    await carol.fails("item-not-found", "get", f"<call xmlns='{C}'/>", p)
    # The keys depend on the channel
    person = in_call((await bob.iq("get", f"<call xmlns='{C}'/>", one))[0])[sessions[alice, one]]
    assert alice.call_key(one, ids[one], person) == bob.call_key(one, ids[one], person) != bob.call_key(two, ids[one], person)

    async def renew():
        while True:
            await asyncio.sleep(1)
            for (d, c), s in list(sessions.items()):
                await d.join_call(c, s)
    t = asyncio.create_task(renew())
    try:
        await alice.change(g, x("block-posting", bob, one))
        q = await harness.livekit.asked("UpdateParticipant", room=ids[one], identity=sessions[bob, one])
        assert q[1]["permission"]["canPublish"] is False
        assert not [q for q in harness.livekit.requests if q[0] == "UpdateParticipant" and q[1]["room"] == ids[p]], "a block is for one channel"
        await alice.change(g, x("allow-posting", bob, one))
        for _ in range(50):
            q = [q for q in harness.livekit.requests if q[0] == "UpdateParticipant" and q[1]["room"] == ids[one]]
            if len(q) == 2:
                break
            await asyncio.sleep(0.1)
        assert q[1][1]["permission"]["canPublish"] is True
        # Out of the private channel means out of its call only
        s = sessions.pop((bob, p))
        await alice.change(g, x("exclude", bob, p))
        await harness.livekit.asked("RemoveParticipant", room=ids[p], identity=s)
        await news_of(alice, p, "left", s)
        assert set(in_call((await alice.iq("get", f"<call xmlns='{C}'/>", one))[0])) == {sessions[alice, one], sessions[bob, one]}
        # A deleted channel ends its call
        s = sessions.pop((carol, two))
        await alice.change(g, f"<delete-channel id='{cid(two)}'/>")
        await harness.livekit.asked("DeleteRoom", room=ids[two])
        sessions.pop((alice, p))
        await alice.change(g, f"<delete-channel id='{cid(p)}'/>")
        await harness.livekit.asked("DeleteRoom", room=ids[p])
        assert not [q for q in harness.livekit.requests if q[0] == "DeleteRoom" and q[1]["room"] == ids[one]]
        # Removal from the space
        s = sessions.pop((bob, one))
        await alice.change(g, f"<remove jid='{bob.bare}'/>")
        await harness.livekit.asked("RemoveParticipant", room=ids[one], identity=s)
    finally:
        t.cancel()


async def test_calls_unencrypted(who, _):
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    g = await group_of(alice, bob, policy="encryption='none'")
    a, _r = await alice.join_call(g)
    b, r = await bob.join_call(g)
    assert set(in_call(r)) == {a, b}


async def test_restart_calls(who, servers):
    """A call survives a restart of the server"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    g = await group_of(alice, bob)
    a, r = await alice.join_call(g)
    b, _r = await bob.join_call(g)
    call = r.find("{*}call").get("id")
    await alice.close()
    servers["a.test"].stop()
    servers["a.test"].start()
    await alice.connect()
    await alice.returns()
    await alice.spaces()
    _, r = await alice.join_call(g, a, f" call='{call}'")
    assert set(in_call(r)) == {a, b}
    # Bob does not report back, Alice does
    left = asyncio.create_task(news_of(alice, g, "left", b))
    while not left.done():
        await asyncio.sleep(1)
        await alice.join_call(g, a, f" call='{call}'")
    await left


# One-on-one calls. The host is always a.test.

ago = lambda t: (datetime.datetime.now(datetime.timezone.utc) - datetime.datetime.fromisoformat(t)).total_seconds()


class Call:
    """What one device sees of the call with another account"""

    def __init__(self, device, other, host):
        self.d, self.other, self.host, self.session, self.id = device, other.bare, host.bare, None, None

    def xml(self, name, **attr):
        return f"<{name} xmlns='{C}' with='{self.other}'" + "".join(f" {k}='{v}'" for k, v in attr.items()) + "/>"

    def join_xml(self, session, **attr):
        return self.xml("join", device=self.d.id, session=session, **attr)

    async def join(self, session=None, **attr):
        session = session or secrets.token_hex(16)
        r = (await self.d.iq("set", self.join_xml(session, **attr), self.host))[0]
        assert (r.get("session"), r.get("with")) == (session, self.other)
        self.session, self.id = session, r.find("{*}call").get("id")
        return r

    async def renew(self):
        return await self.join(self.session, call=self.id)

    async def ask(self, name, **attr):
        await self.d.iq("set", self.xml(name, call=self.id, **attr), self.host)

    async def current(self):
        r = (await self.d.iq("get", self.xml("call"), self.host))[0]
        assert r.get("with") == self.other
        return r

    async def told(self, name, test=lambda x: True, timeout=15):
        """The next announcement of this kind"""
        found = lambda m: next((x for x in m.findall(f"{{{C}}}{name}") if x.get("with") == self.other and test(x)), None)
        m = await self.d.wait(lambda m: m.get("from") == self.host and found(m) is not None, f"<{name}/>", timeout)
        assert m.get("type", "normal") == "normal" and m.get("to") == self.d.bare
        kept = name in ("started", "ended")
        assert (m.find(f"{{{HINTS}}}store") is not None, m.find(f"{{{HINTS}}}no-store") is not None) == (kept, not kept)
        return found(m)

    async def quiet(self, name, seconds=1):
        await asyncio.sleep(seconds)
        assert not [m for m in self.d.inbox if m.find(f"{{{C}}}{name}") is not None], f"{self.d.full} was told <{name}/>"

    def renewing(self):
        async def run():
            while True:
                await asyncio.sleep(1)
                await self.renew()
        return asyncio.create_task(run())


async def chat_of(a, b):
    """Both have the other in their roster, and the chat has an MLS group with all their devices"""
    await a.befriend(b)
    await a.start(b.bare)
    ep = await a.commit(b.bare)
    await b.at_epoch(a.bare, ep)


def is_ds(jid, other):
    h = lambda j: hashlib.sha256(j.encode()).digest()
    return h(jid) < h(other)


def pair(who, ds):
    """An account at a.test, which hosts the call, and one at b.test. 'ds' says whether the first also hosts the MLS group."""
    for u in ("alice", "dave"):
        for v in ("bob", "carol"):
            a, b = who(u, "a.test"), who(v, "b.test")
            if is_ds(a.bare, b.bare) == ds:
                return a, b
    raise AssertionError("no such pair of names")


async def test_direct_calls(who, _):
    """Call, ring, answer, move, address, hang up"""
    alice, bob = pair(who, True)
    await alice.setup(), await bob.setup()
    # Hears of calls although it has not asked for anything and other devices have a higher priority
    tablet = who(bob.user.split("-")[0], "b.test", "tablet")
    await tablet.connect()
    tablet.w.write(b"<presence><priority>-1</priority></presence>")
    a, b, t = Call(alice, bob, alice), Call(bob, alice, alice), Call(tablet, alice, alice)
    await alice.fails("item-not-found", "set", a.join_xml("1" * 32), alice.bare)  # no MLS group
    await chat_of(alice, bob)
    features = lambda r: {f.get("var") for f in r.iter("{http://jabber.org/protocol/disco#info}feature")}
    info = "<query xmlns='http://jabber.org/protocol/disco#info'/>"
    assert {C, C + "#host"} <= features(await bob.iq("get", info, alice.bare))
    assert C in (f := features(await alice.iq("get", info, bob.bare))) and C + "#host" not in f
    await alice.fails("service-unavailable", "set", a.join_xml("1" * 32), bob.bare)

    # Requests that are wrong
    eve = await who("carol" if bob.user.startswith("bob") else "bob", "b.test").setup()
    await eve.fails("item-not-found", "set", Call(eve, bob, alice).join_xml("1" * 32), alice.bare)
    await alice.fails("bad-request", "set", Call(alice, alice, alice).join_xml("1" * 32), alice.bare)
    await alice.fails("bad-request", "set", f"<join xmlns='{C}' device='{alice.id}' session='{'1' * 32}'/>", alice.bare)
    await alice.fails("bad-request", "set", a.join_xml("x"), alice.bare)
    await alice.fails("bad-request", "set", a.join_xml("1" * 32, media="smell"), alice.bare)
    await alice.fails("item-not-found", "set", a.join_xml("1" * 32, call="2" * 32), alice.bare)
    await alice.fails("forbidden", "set", a.xml("join", device="0" * 32, session="1" * 32), alice.bare, "not-in-mls-group")
    await bob.fails("forbidden", "set", b.xml("join", device=alice.id, session="1" * 32), alice.bare, "not-in-mls-group")
    assert (await b.current()).get("id") is None

    r = await a.join(media="video")
    b.id = t.id = a.id
    claims = harness.token_claims(r.find("{*}livekit").get("token"))
    assert claims["sub"] == a.session and claims["video"]["room"] == a.id and claims["video"]["canPublish"] is True
    assert alice.user not in str(claims) and bob.user not in str(claims)
    assert (r.find("{*}stun").get("host"), r.find("{*}stun").get("port"), r.get("lease")) == ("turn.a.test", "3478", "4")
    p = in_call(r)[a.session]
    assert (p.get("jid"), p.get("device"), p.get("address")) == (alice.bare, alice.id, alice.full)
    for x in (a, b, t):
        s = await x.told("started")
        assert (s.get("call"), s.get("actor"), s.get("media"), s.get("ring")) == (a.id, alice.bare, "video", "true") and ago(s.get("stamp")) < 4
        assert (await x.told("participants"))[0].get("session") == a.session

    # The first device that rings is announced to the caller's account only
    await b.ask("ringing"), await b.ask("ringing")
    assert (await a.told("ringing")).get("call") == a.id
    await a.quiet("ringing", 0.5), await b.quiet("ringing", 0)
    await alice.fails("not-allowed", "set", a.xml("decline", call=a.id), alice.bare)

    b.id = None
    await b.join(call=a.id)
    await asyncio.sleep(0.2)
    call = await a.current()
    assert set(in_call(call)) == {a.session, b.session} and (call.get("id"), call.get("actor"), call.get("media")) == (a.id, alice.bare, "video")
    for x in (a, t):
        assert (await x.told("participants"))[0].get("address") == bob.full
    await bob.fails("item-not-found", "set", b.xml("decline", call=a.id), alice.bare)
    await bob.fails("item-not-found", "set", b.xml("leave", call=a.id, session=a.session), alice.bare)
    tasks = [a.renewing(), b.renewing()]
    await asyncio.sleep(7)  # longer than it may ring, and than a lease

    # Bob's laptop takes over
    laptop = await who(bob.user.split("-")[0], "b.test", "laptop").setup(first=False)
    await alice.wait(lambda m: m.find(f"{{{M}}}proposals") is not None, "proposal")
    ep = await alice.commit(bob.bare)
    await laptop.at_epoch(alice.bare, ep)
    l = Call(laptop, alice, alice)
    await laptop.fails("conflict", "set", l.join_xml("3" * 32), alice.bare, "joined-elsewhere")
    tasks.pop().cancel()
    await l.join(call=a.id, move="true")
    tasks.append(l.renewing())
    m = await a.told("participants")
    assert [(x.tag.split("}")[1], x.get("session")) for x in m] == [("participant", l.session), ("left", b.session)]
    await harness.livekit.asked("RemoveParticipant", room=a.id, identity=b.session)
    await bob.fails("conflict", "set", b.join_xml(b.session, call=a.id), alice.bare, "joined-elsewhere")

    # Alice comes back with another resource
    tasks.pop(0).cancel()
    await alice.close()
    alice.resource, alice.full = "other", f"{alice.bare}/other"
    await alice.connect()
    await alice.returns()
    await a.renew()
    tasks.append(a.renewing())
    p = (await l.told("participants", lambda x: x[0].get("jid") == alice.bare))[0]
    assert (p.get("session"), p.get("address")) == (a.session, alice.full)

    # Any device of an account can end its session, and the call ends for both
    await bob.iq("set", b.xml("leave", call=a.id, session=l.session), alice.bare)
    for x in (a, b, t):
        e = await x.told("ended")
        assert (e.get("call"), e.get("actor"), e.get("media"), e.get("reason")) == (a.id, alice.bare, "video", None) and 7 <= int(e.get("duration")) < 40
    for x in tasks:
        x.cancel()
    await harness.livekit.asked("DeleteRoom", room=a.id)
    assert (await a.current()).get("id") is None
    # The archives of both have the start and the end, and nothing else
    for d in (alice, bob):
        kept = [x.tag.split("}")[1] for m in await d.archive() for x in m if x.tag.startswith(f"{{{C}}}")]
        assert kept == ["started", "ended"], kept


async def test_direct_calls_end(who, _):
    """Declined, cancelled, missed, lost, and two who call at once. The other server hosts the MLS group."""
    alice, bob = pair(who, False)
    await alice.setup(), await bob.setup()
    await chat_of(alice, bob)
    a, b = Call(alice, bob, alice), Call(bob, alice, alice)

    async def ended(actor, reason, answered=False, media="audio"):
        for x in (a, b):
            e = await x.told("ended")
            assert (e.get("actor"), e.get("reason"), e.get("media"), e.get("duration") is not None) == (actor.bare, reason, media, answered), ET.tostring(e)
            assert ago(e.get("stamp")) < 4

    await a.join()
    b.id = (await b.told("started")).get("call")
    await b.ask("decline")
    await ended(alice, "declined")
    await bob.fails("item-not-found", "set", b.join_xml("1" * 32, call=b.id), alice.bare)

    # Bob calls, on the server of Alice
    await b.join(media="video")
    assert (await a.told("started", lambda x: x.get("actor") == bob.bare)).get("call") == b.id
    await b.ask("leave", session=b.session)
    await ended(bob, "cancelled", media="video")

    await a.join()
    t = a.renewing()
    await ended(alice, "missed")
    t.cancel()

    # Nobody is heard from. The lease is shorter than the time for ringing.
    await a.join()
    await ended(alice, "lost")
    a.d.inbox.clear(), b.d.inbox.clear()

    # Both call: one call, which counts as answered
    await asyncio.gather(a.join(), b.join())
    assert a.id == b.id
    t = a.renewing()
    s = await a.told("started")
    await ended(alice if s.get("actor") == alice.bare else bob, "lost", True)
    t.cancel()


async def test_direct_calls_removed(who, _):
    """Devices that are removed during the call, and a reset of the MLS group"""
    alice, bob = pair(who, True)
    await alice.setup(), await bob.setup()
    bob2, alice2 = await who(bob.user.split("-")[0], "b.test", "laptop").setup(first=False), await who(alice.user.split("-")[0], "a.test", "laptop").setup(first=False)
    await chat_of(alice, bob)
    a, b = Call(alice, bob, alice), Call(bob, alice, alice)
    await a.join(), await b.join()
    # The call goes on without the MLS group and with a new one that Bob is not in yet
    await alice.iq("set", f"<reset xmlns='{M}' with='{bob.bare}' group-id='{alice.group_id(bob.bare)}'/>", alice.bare)
    await a.renew(), await b.renew()
    await bob.fails("item-not-found", "set", b.join_xml("1" * 32), alice.bare)
    await alice.start(bob.bare)
    await a.renew(), await b.renew()
    ep = await alice.commit(bob.bare)
    await bob.at_epoch(alice.bare, ep)
    await a.renew(), await b.renew()
    # Bob's server announces that the device is gone, and nobody has to commit
    await bob2.iq("set", f"<remove-device xmlns='{M}' device='{bob.id}'/>")
    e = await a.told("ended", timeout=3)
    assert e.get("duration") is not None and e.get("reason") is None
    await harness.livekit.asked("RemoveParticipant", room=a.id, identity=b.session)
    await bob.fails("forbidden", "set", b.join_xml("1" * 32), alice.bare, "not-in-mls-group")
    # A device of an account on the server that hosts the call
    await a.join()
    await alice2.iq("set", f"<remove-device xmlns='{M}' device='{alice.id}'/>")
    e = await Call(alice2, bob, alice).told("ended", lambda e: e.get("call") == a.id, 3)
    assert e.get("reason") == "cancelled"


async def test_direct_calls_blocked(who, _):
    """A blocked caller sees a call that nobody answers, wherever the call is hosted"""
    alice, bob = pair(who, True)
    await alice.setup(), await bob.setup()
    await chat_of(alice, bob)
    a, b = Call(alice, bob, alice), Call(bob, alice, alice)
    block = lambda d, other, name="block": d.iq("set", f"<{name} xmlns='urn:xmpp:blocking'><item jid='{other.bare}'/></{name}>")
    # At the host
    await block(alice, bob)
    await b.join()
    assert (await b.current()).get("id") == b.id
    t = b.renewing()
    assert (await b.told("started")).get("call") == b.id
    assert (await b.told("ended")).get("reason") == "missed"
    t.cancel()
    await a.quiet("started"), await a.quiet("ended", 0), await a.quiet("participants", 0)
    await alice.fails("not-acceptable", "set", a.join_xml("1" * 32), alice.bare)
    await block(alice, bob, "unblock")
    # At the other server
    await block(bob, alice)
    await a.join()
    await a.told("started")
    await a.ask("leave", session=a.session)
    await a.told("ended")
    await b.quiet("started"), await b.quiet("ended", 0)
    assert not [m for m in await bob.archive() if (x := m.find(f"{{{C}}}started")) is not None and x.get("call") == a.id]
    assert not [m for m in alice.inbox if m.get("type") == "error"]


async def test_restart_direct_calls(who, servers):
    """Calls survive a restart, and one that rings still ends"""
    alice, bob = pair(who, True)
    dave = who("dave" if alice.user.startswith("alice") else "alice", "a.test")
    await alice.setup(), await bob.setup(), await dave.setup()
    await chat_of(alice, bob), await chat_of(alice, dave)
    host = alice if is_ds(alice.bare, dave.bare) else dave
    a, b, c, d = Call(alice, bob, alice), Call(bob, alice, alice), Call(alice, dave, host), Call(dave, alice, host)
    await a.join(), await b.join(), await c.join()
    await d.told("started")
    await alice.close(), await dave.close()
    servers["a.test"].stop()
    servers["a.test"].start()
    for x in (alice, dave):
        await x.connect()
        await x.returns()
    assert set(in_call(await a.renew())) == {a.session, b.session}
    t = [a.renewing(), b.renewing(), c.renewing()]
    assert (await d.told("ended")).get("reason") == "missed"
    assert (await c.told("ended")).get("call") == c.id
    assert (await b.renew()).find("{*}call").get("id") == a.id
    for x in t:
        x.cancel()


async def test_direct_calls_push(who, _):
    """One push notification for a call that rings, none for one's own and those of strangers"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "a.test").setup(), await who("carol", "a.test").setup()
    await chat_of(alice, bob)
    await carol.start(bob.bare)
    ep = await carol.commit(bob.bare)
    await bob.at_epoch(carol.bare, ep)
    service = await who("dave", "a.test").setup()
    pushes = lambda node: [m for m in service.inbox if m.tag.endswith("}iq") and m.find(f".//{{http://jabber.org/protocol/pubsub}}publish[@node='{node}']") is not None]
    for x in (alice, bob):
        await x.iq("set", f"<enable xmlns='urn:xmpp:push:0' jid='{service.full}' node='{x.user}'/>")
    laptop = await who("bob", "a.test", "laptop").setup(first=False)
    await bob.close()

    async def call(caller):
        await asyncio.sleep(1.5)  # what others were pushed for
        service.inbox.clear()
        x = Call(caller, bob, caller if is_ds(caller.bare, bob.bare) else bob)
        await x.join()
        await asyncio.sleep(1.5)
        await x.ask("leave", session=x.session)
        await x.told("ended")
        await asyncio.sleep(1.5)
        assert not pushes(alice.user)
        return len(pushes(bob.user))
    # MLS: the laptop is new, but Alice's device stays in the group and may call
    assert await call(alice) == 1
    assert await call(carol) == 0
    # The same if none of Bob's devices is connected
    await laptop.close()
    await asyncio.sleep(1.5)
    service.inbox.clear()
    x = Call(alice, bob, alice if is_ds(alice.bare, bob.bare) else bob)
    await x.join()
    await asyncio.sleep(1.5)
    n = pushes(bob.user)
    assert len(n) == 1 and "New Message!" in ET.tostring(n[0]).decode()
    await x.ask("leave", session=x.session)
    await asyncio.sleep(1.5)
    assert len(pushes(bob.user)) == 1


async def test_calls_media(who, _):
    """Real audio through a real LiveKit server, encrypted with keys from MLS"""
    import numpy as np
    from livekit import rtc
    from livekit.rtc._proto import e2ee_pb2 as proto_e2ee
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "b.test").setup()
    g = await group_of(alice, bob, carol)
    calls = {}
    for d in (alice, bob, carol):
        d.session, r = await d.join_call(g)
        calls[d] = r
    call = calls[carol].find("{*}call").get("id")
    people = in_call(calls[carol])
    assert len(people) == 3

    async def renew():
        while True:
            await asyncio.sleep(1)
            for d in (alice, bob):
                await d.join_call(g, d.session)

    def install(d, own=True):
        for s, p in people.items():
            if own or s != d.session:
                key, index = d.call_key(g, call, p)
                d.room.e2ee_manager.key_provider.set_key(s, key.encode(), index)

    def use(d):
        index = d.epoch(g) % 16
        key, _ = d.call_key(g, call, people[d.session])
        d.room.e2ee_manager.key_provider.set_key(d.session, key.encode(), index)
        for f in d.room.e2ee_manager.frame_cryptors():
            if f.participant_identity == d.session:
                f.set_key_index(index)

    rate = 48000
    heard = {d: [] for d in (bob, carol)}
    tasks = [asyncio.create_task(renew())]

    async def listen(d, track):
        async for ev in rtc.AudioStream(track, sample_rate=rate, num_channels=1):
            heard[d].append(np.frombuffer(ev.frame.data, dtype=np.int16).copy())

    async def tone(d):
        """How strong the tone is in the last second heard, compared to everything else"""
        heard[d].clear()
        await asyncio.sleep(1.5)
        x = np.concatenate(heard[d] or [np.zeros(rate // 2, np.int16)])[-rate:].astype(float)
        spectrum = np.abs(np.fft.rfft(x * np.hanning(len(x)))) ** 2
        f = np.fft.rfftfreq(len(x), 1 / rate)
        return float(np.sqrt(np.mean(x ** 2))), float(spectrum[(f > 420) & (f < 460)].sum() / (spectrum.sum() + 1e-9))

    try:
        for d in (alice, bob, carol):
            d.room = rtc.Room()
            d.gone = asyncio.Event()
            d.room.on("track_subscribed", lambda t, pub, p, d=d: d in heard and tasks.append(asyncio.create_task(listen(d, t))))
            d.room.on("disconnected", lambda *_, d=d: d.gone.set())
            lk = calls[d].find("{*}livekit")
            options = rtc.E2EEOptions(key_provider_options=rtc.KeyProviderOptions(ratchet_window_size=0, failure_tolerance=-1, key_derivation_function=proto_e2ee.KeyDerivationFunction.HKDF))
            await d.room.connect(lk.get("url"), lk.get("token"), rtc.RoomOptions(encryption=options))
            assert d.room.local_participant.identity == d.session
        install(alice)
        install(bob)
        # Carol's client does not have the keys, like the server
        source = rtc.AudioSource(rate, 1)
        track = rtc.LocalAudioTrack.create_audio_track("mic", source)
        await alice.room.local_participant.publish_track(track, rtc.TrackPublishOptions(source=rtc.TrackSource.SOURCE_MICROPHONE))
        use(alice)

        async def play():
            t = 0
            while True:
                x = (8000 * np.sin(2 * np.pi * 440 * np.arange(t, t + rate // 100) / rate)).astype(np.int16)
                await source.capture_frame(rtc.AudioFrame(x.tobytes(), rate, 1, rate // 100))
                t += rate // 100
        tasks.append(asyncio.create_task(play()))
        await asyncio.sleep(2)
        level, share = await tone(bob)
        assert level > 1000 and share > 0.9, f"Bob hears {level}, {share}"
        level, share = await tone(carol)
        assert level < 50, f"Carol hears {level}, {share} without the keys"

        # Carol is removed. LiveKit disconnects her and does not accept her token again.
        await alice.change(g, f"<remove jid='{carol.bare}'/>")
        await asyncio.wait_for(carol.gone.wait(), 5)
        lk = calls[carol].find("{*}livekit")
        try:
            await rtc.Room().connect(lk.get("url"), lk.get("token"))
            raise AssertionError("Carol could connect again")
        except rtc.ConnectError:
            pass
        # New epoch: Bob has the new keys first, then Alice starts to use hers
        ep = await alice.commit(g)
        await bob.at_epoch(g, ep)
        del people[carol.session]
        install(bob)
        level, share = await tone(bob)
        assert level > 1000 and share > 0.9, f"Old key: Bob hears {level}, {share}"
        use(alice)
        await asyncio.sleep(0.5)
        level, share = await tone(bob)
        assert level > 1000 and share > 0.9, f"New key: Bob hears {level}, {share}"
        # With a wrong key at the new index, Bob would hear nothing
        bob.room.e2ee_manager.key_provider.set_key(alice.session, b"wrong", ep % 16)
        await asyncio.sleep(0.5)
        level, share = await tone(bob)
        assert level < 50, f"Wrong key: Bob hears {level}, {share}"
        await alice.iq("set", f"<end xmlns='{GC}' call='{call}'/>", channel_of(g))
        await asyncio.wait_for(bob.gone.wait(), 5)
    finally:
        for t in tasks:
            t.cancel()
        for d in (alice, bob, carol):
            if hasattr(d, "room"):
                await d.room.disconnect()
