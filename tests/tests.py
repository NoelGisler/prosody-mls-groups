"""The scenarios. Each uses accounts of its own, so they run at the same time."""
import asyncio, base64, hashlib, os, secrets
import harness, datetime
from harness import C, G, M, MAM, SID, HINTS, Device, Error, b64

SERVICE = "groups.a.test"


async def group_of(alice, *others, policy="", name="Balcony"):
    """Alice creates a group with friends and the MLS group for it"""
    for o in others:
        await alice.befriend(o)
    members = "".join(f"<member jid='{o.bare}'/>" for o in others)
    r = (await alice.iq("set", f"<create xmlns='{G}' service='{SERVICE}'><info><name>{name}</name></info><policy {policy}/>{members}</create>"))[0]
    g = r.get("jid")
    assert all(m.get("status") == "invited" for m in r), "invitations"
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
    assert pending.find("{*}commitment").text == commitment and pending.get("name") == "Laptop"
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
    # recovery
    await other.fails("item-not-found", "get", f"<recovery xmlns='{M}'/>")
    blob = b64(secrets.token_bytes(60))
    await alice.iq("set", f"<recovery xmlns='{M}'>{blob}</recovery>")
    assert (await other.iq("get", f"<recovery xmlns='{M}'/>"))[0].text == blob
    # others can't ask for it, or act on the account
    bob = await who("bob", "b.test").setup()
    await bob.fails("forbidden", "get", f"<recovery xmlns='{M}'/>", alice.bare)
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
    await new.iq("get", f"<groups xmlns='{G}'/>")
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
    index = next(i for i, a in alice.m("members", conv=conv)["list"] if a == bob.bare)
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
    await carol.wait(lambda m: (x := m.find(f"{{{G}}}groups/{{{G}}}group")) is not None and x.get("status") == "none", "removal")
    assert g not in (await carol.groups())[0]
    await carol.fails("item-not-found", "get", f"<state xmlns='{G}'/>", g)
    mid, _ = carol.message(g, "let me in", data=early)
    await refused(carol, mid, "forbidden")
    ep = await alice.commit(g)
    await bob.at_epoch(g, ep)
    await say(alice, g, "four", bob)
    assert not any(t == "four" for t in carol.plain.values())

    # Bob finds everything in his own archive, without gaps, and with one query
    seqs = [int(x.get("seq")) for m in await bob.archive() if (x := m.find(f"{{{G}}}entry")) is not None and x.get("seq")]
    assert seqs == list(range(seqs[0], seqs[0] + len(seqs))), seqs
    assert (await bob.groups())[0][g].get("name") == "Balcony"


async def test_group_devices(who, _):
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    g = await group_of(alice, bob)
    # A second device sees the group without joining, and is proposed
    bob.inbox.clear()
    laptop = await who("bob", "b.test", "laptop").setup(first=False)
    assert (await laptop.groups())[0][g].get("status") == "member"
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


async def test_group_invitation(who, _):
    """Strangers are asked"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "a.test").setup()
    r = (await alice.iq("set", f"<create xmlns='{G}' service='{SERVICE}'><info><name>Strangers</name></info><member jid='{bob.bare}'/><member jid='{carol.bare}'/><member jid='nobody@b.test'/></create>"))[0]
    g = r.get("jid")
    assert {m.get("jid"): m.get("status") for m in r} == {bob.bare: "invited", carol.bare: "invited", "nobody@b.test": "failed"}
    await alice.start(g)
    groups, r = await bob.groups()
    assert groups[g].get("status") == "invited" and groups[g].get("inviter") == alice.bare and groups[g].get("name") == "Strangers"
    expires = datetime.datetime.fromisoformat(groups[g].get("expires"))
    assert 5 < (expires - datetime.datetime.now(datetime.timezone.utc)).total_seconds() < 9, expires
    ver = r.get("ver")
    await bob.fails("item-not-found", "get", f"<state xmlns='{G}'/>", g)
    # A client can't go around its account server
    await bob.fails("forbidden", "set", f"<accept xmlns='{G}'/>", g)
    await bob.iq("set", f"<accept xmlns='{G}' group='{g}' name='Bobby'/>")
    e, m = await alice.entry(g, lambda e, m: e.find("{*}change/{*}add[@jid='%s']" % bob.bare) is not None)
    assert e.find("{*}change/{*}add").get("name") == "Bobby" and e.get("actor") == alice.bare
    ep = await alice.commit(g)
    await bob.at_epoch(g, ep)
    await say(bob, g, "thanks", alice)
    groups, r = await bob.groups(f" ver='{ver}'")
    assert r.get("partial") == "true" and groups[g].get("status") == "member"
    # Declining is not visible to the group
    await carol.iq("set", f"<decline xmlns='{G}' group='{g}'/>")
    s = await alice.state(g)
    assert s.find("{*}member[@jid='%s']" % carol.bare).get("status") == "invited"
    # An invitation is withdrawn
    dave = await who("dave", "b.test").setup()
    await alice.change(g, f"<add jid='{dave.bare}'/>")
    assert (await dave.groups())[0][g].get("status") == "invited"
    await alice.change(g, f"<remove jid='{dave.bare}'/>")
    await dave.wait(lambda m: (x := m.find(f"{{{G}}}groups/{{{G}}}group")) is not None and x.get("status") == "none", "withdrawal")
    await dave.fails("item-not-found", "set", f"<accept xmlns='{G}' group='{g}'/>")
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
    assert p.get("members") == "1" and p.find("{*}info/{*}name").text == "Balcony"
    await bob.fails("item-not-found", "set", f"<join xmlns='{G}' group='{g}' token='wrong'/>")
    r = await bob.iq("set", f"<join xmlns='{G}' group='{g}' token='{token}'/>")
    assert r[0].get("status") == "member"
    await alice.entry(g, lambda e, m: e.get("actor") == bob.bare)
    await bob.at_epoch(g, await alice.commit(g))
    await say(bob, g, "found the link", alice)
    assert (await bob.state(g)).find("{*}link") is None
    # With approval
    await alice.change(g, "<policy approval='true'/>")
    r = await carol.iq("set", f"<join xmlns='{G}' group='{g}' token='{token}'/>")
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
    await carol.fails("item-not-found", "set", f"<join xmlns='{G}' group='{g}' token='{token}'/>")
    # A new link
    await alice.change(g, "<new-link/>")
    await dave.fails("item-not-found", "set", f"<join xmlns='{G}' group='{g}' token='{token}'/>")
    # Rejection
    token = (await alice.state(g)).find("{*}link").get("token")
    await dave.iq("set", f"<join xmlns='{G}' group='{g}' token='{token}'/>")
    await alice.change(g, f"<remove jid='{dave.bare}'/>")
    await dave.wait(lambda m: (x := m.find(f"{{{G}}}groups/{{{G}}}group")) is not None and x.get("status") == "none", "rejection")


async def test_group_roles(who, _):
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "a.test").setup()
    g = await group_of(alice, bob, carol, policy="encryption='none' send='admin'")
    send = lambda d, i: d.w.write(f"<message type='groupchat' to='{g}' id='{i}'><body>hey</body></message>".encode())
    send(bob, "r1")
    await refused(bob, "r1", "forbidden")
    await bob.fails("forbidden", "set", f"<change xmlns='{G}'><role jid='{bob.bare}' role='owner'/></change>", g)
    # all or nothing
    before = await alice.state(g)
    await alice.fails("item-not-found", "set", f"<change xmlns='{G}'><info><name>X</name></info><role jid='nobody@a.test' role='admin'/></change>", g)
    after = await alice.state(g)
    assert after.get("version") == before.get("version") and after.find("{*}info/{*}name").text == "Balcony"
    r = await alice.change(g, f"<role jid='{bob.bare}' role='admin'/><info><name>Roof</name></info>")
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
    assert [c.get("version") for c in s.findall("{*}change")] == [str(v)] and s.find("{*}info") is None
    # the owner leaves, the admin takes over
    await alice.iq("set", f"<leave xmlns='{G}' group='{g}'/>")
    e, _ = await carol.entry(g, lambda e, m: e.find("{*}change/{*}remove") is not None)
    assert e.find("{*}change/{*}role").attrib == {"jid": bob.bare, "role": "owner"} and e.get("actor") == alice.bare
    await alice.fails("item-not-found", "get", f"<state xmlns='{G}'/>", g)
    # from none to mls, and not back
    await bob.change(g, "<policy encryption='mls' send='member'/>")
    await bob.fails("not-allowed", "set", f"<change xmlns='{G}'><policy encryption='none'/></change>", g)
    send(bob, "r3")
    await refused(bob, "r3", "bad-request")
    await bob.start(g)
    await carol.at_epoch(g, await bob.commit(g))
    await say(carol, g, "now encrypted", bob)
    await bob.change(g, "<delete/>")
    await carol.wait(lambda m: (x := m.find(f"{{{G}}}groups/{{{G}}}group")) is not None and x.get("status") == "none", "deletion")
    await bob.fails("item-not-found", "get", f"<state xmlns='{G}'/>", g)


async def test_group_messages(who, _):
    """Positions, moderation, short-lived messages, forged elements, settings"""
    alice, bob = await who("alice", "a.test").setup(), await who("bob", "b.test").setup()
    g = await group_of(alice, bob)
    id_ = await say(bob, g, "something bad", alice)
    e, m = await alice.entry(g, lambda e, m: m.get("id") == id_)
    seq, sid = int(e.get("seq")), m.find(f"{{{SID}}}stanza-id[@by='{g}']").get("id")
    bob.w.write(f"<message type='groupchat' id='p1' to='{g}'><position xmlns='{G}' delivered='{seq}' displayed='{seq - 1}'/></message>".encode())
    e, m = await alice.entry(g, lambda e, m: m.find(f"{{{G}}}positions") is not None)
    assert m.find(f"{{{G}}}positions")[0].attrib == {"jid": bob.bare, "delivered": str(seq), "displayed": str(seq - 1)}
    r = (await alice.iq("get", f"<positions xmlns='{G}'/>", g))[0]
    assert r[0].get("delivered") == str(seq)

    # A new policy applies to later messages only
    assert e.get("expire") is None
    await alice.change(g, "<policy expire='3600'/>")
    later = await say(alice, g, "for an hour", bob)
    e, _ = await bob.entry(g, lambda e, m: m.get("id") == later)
    assert e.get("expire") == "3600"
    await alice.change(g, "<policy expire='0'/>")

    typing, _ = bob.message(g, "typing", hint="no-store")
    e, _ = await alice.entry(g, lambda e, m: m.get("id") == typing)
    assert e.get("seq") is None and e.get("actor") == bob.bare

    data = bob.m("encrypt", conv=g, text="forged", aad=b64(b"\x01\x01f"))["data"]
    bob.sent["f"] = "forged"
    bob.w.write(f"<message type='groupchat' id='f' to='{g}'><entry xmlns='{G}' seq='1' actor='{alice.bare}'/><encrypted xmlns='{M}'>{data}</encrypted></message>".encode())
    e, m = await alice.entry(g, lambda e, m: m.get("id") == "f")
    assert len(m.findall(f"{{{G}}}entry")) == 1 and e.get("actor") == bob.bare
    for bad in (f"<commit xmlns='{M}' epoch='1'/>", "<body>plain</body>",
                *(f"<encrypted xmlns='{M}'>{data}</encrypted><{x}>plain</{x}>" for x in ("body", "subject", "thread"))):
        bob.w.write(f"<message type='groupchat' id='bad' to='{g}'>{bad}</message>".encode())
        await refused(bob, "bad", "bad-request")

    mod = f"<moderate xmlns='urn:xmpp:message-moderate:1' id='{sid}'><retract xmlns='urn:xmpp:message-retract:1'/><reason>no</reason></moderate>"
    await bob.fails("forbidden", "set", mod, g)
    await alice.iq("set", mod, g)
    await bob.entry(g, lambda e, m: m.find("{urn:xmpp:message-retract:1}retract") is not None)
    for d in (alice, bob):
        old = [m for m in await d.archive() if m.get("id") == id_]
        assert len(old) == 1 and old[0].find(f"{{{M}}}encrypted") is None and old[0].find(f"{{{G}}}entry").get("deleted") == "true"
    old = [m for m in await alice.archive(to=g) if m.get("id") == id_]
    assert old[0].find(f"{{{M}}}encrypted") is None and old[0].find(f"{{{G}}}entry").get("seq") == str(seq)

    await bob.iq("set", f"<group xmlns='{G}' jid='{g}'><settings><mute xmlns='x:y'/></settings></group>")
    n = await bob.wait(lambda m: m.find(f"{{{G}}}groups") is not None and m.find(".//{x:y}mute") is not None, "settings")
    assert n.get("type") == "headline" and (await bob.groups())[0][g].find(".//{x:y}mute") is not None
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
    await bob2.iq("get", f"<groups xmlns='{G}'/>")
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
    g = await group_of(alice, bob, policy="expire='2'")
    dave = await who("dave", "b.test").setup()
    await alice.change(g, f"<add jid='{dave.bare}'/>")
    invited = asyncio.get_running_loop().time()
    assert (await dave.groups())[0][g].get("status") == "invited"
    id_ = await say(alice, g, "gone soon", bob, laptop)
    await alice.change(g, "<policy expire='0'/>")  # the message expires all the same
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
    await dave.wait(lambda m: (x := m.find(f"{{{G}}}groups/{{{G}}}group")) is not None and x.get("status") == "none", "end of the invitation")
    await dave.fails("item-not-found", "set", f"<accept xmlns='{G}' group='{g}'/>")

    # Leaving works while the group's server is down
    await alice.close()
    servers["a.test"].stop()
    await bob.iq("set", f"<leave xmlns='{G}' group='{g}'/>")
    assert g not in (await bob.groups())[0]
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


# Calls

def in_call(el):
    return {p.get("session"): p for p in el.iter(f"{{{C}}}participant")}


async def news_of(client, group, what, session, timeout=15):
    m = await client.wait(lambda m: m.get("from") == group and any(x.get("session") == session for x in m.iterfind(f"{{{C}}}participants/{{{C}}}{what}")), f"{what} {session}", timeout)
    assert m.find(f"{{{G}}}entry").get("seq") is None and m.find(f"{{{HINTS}}}no-store") is not None
    return next(x for x in m.iterfind(f"{{{C}}}participants/{{{C}}}{what}") if x.get("session") == session)


async def test_calls(who, _):
    """Start, join from another server, decline, limits, leave, end"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "b.test").setup()
    bob2 = await who("bob", "b.test", "laptop").setup(first=False)
    g = await group_of(alice, bob, carol)
    assert C in [f.get("var") for f in (await alice.iq("get", "<query xmlns='http://jabber.org/protocol/disco#info'/>", g)).iter("{http://jabber.org/protocol/disco#info}feature")]
    assert (await bob.iq("get", f"<call xmlns='{C}'/>", g))[0].get("id") is None
    before = int((await alice.state(g)).get("seq"))
    version = (await alice.state(g)).get("version")

    # The device has to be in the MLS group, and the values have to be valid
    await alice.fails("forbidden", "set", f"<join xmlns='{C}' device='{'0' * 32}' session='{'1' * 32}'/>", g, "not-in-mls-group")
    await alice.fails("forbidden", "set", f"<join xmlns='{C}' device='{bob.id}' session='{'1' * 32}'/>", g, "not-in-mls-group")
    await alice.fails("bad-request", "set", f"<join xmlns='{C}' device='{alice.id}' session='x'/>", g)
    await alice.fails("item-not-found", "set", f"<join xmlns='{C}' device='{alice.id}' session='{'1' * 32}' call='{'2' * 32}'/>", g)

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
    await bob.iq("set", f"<decline xmlns='{C}' call='{call}'/>", g)
    for d in (bob, bob2):
        await d.wait(lambda m: m.find(f"{{{C}}}declined[@call='{call}']") is not None, "decline")
    assert not any(m.find(f"{{{C}}}declined") is not None for m in alice.inbox + carol.inbox)

    # and joins with the other one after all
    b, r = await bob2.join_call(g, attr=f" call='{call}'")
    assert set(in_call(r)) == {a, b}
    await news_of(alice, g, "participant", b)
    assert set(in_call((await carol.iq("get", f"<call xmlns='{C}'/>", g))[0])) == {a, b}
    # A session belongs to one device
    await carol.fails("conflict", "set", f"<join xmlns='{C}' device='{carol.id}' session='{b}'/>", g)
    await carol.fails("item-not-found", "set", f"<leave xmlns='{C}' call='{call}' session='{b}'/>", g)
    c, _r = await carol.join_call(g)
    await bob.fails("resource-constraint", "set", f"<join xmlns='{C}' device='{bob.id}' session='{'3' * 32}'/>", g)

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
    assert set(in_call((await carol.iq("get", f"<call xmlns='{C}'/>", g))[0])) == {a, b}
    await carol.fails("conflict", "set", f"<join xmlns='{C}' device='{carol.id}' session='{c}'/>", g)

    # The call ends with the last participant
    await bob2.iq("set", f"<leave xmlns='{C}' call='{call}' session='{b}'/>", g)
    await news_of(alice, g, "left", b)
    await bob.fails("forbidden", "set", f"<end xmlns='{C}' call='{call}'/>", g)
    await alice.iq("set", f"<leave xmlns='{C}' call='{call}' session='{a}'/>", g)
    for d in (alice, bob):
        e, m = await d.entry(g, lambda e, m: m.find(f"{{{C}}}ended") is not None, "end of the call")
        assert int(e.get("seq")) == before + 2 and e.get("actor") is None and 7 <= int(m.find(f"{{{C}}}ended").get("duration")) < 40
    await harness.livekit.asked("DeleteRoom", room=call)
    assert (await alice.state(g)).get("version") == version

    # A second call has another ID; an admin ends it for all
    b, r = await bob.join_call(g)
    call2 = r.find("{*}call").get("id")
    assert call2 != call
    await alice.fails("item-not-found", "set", f"<end xmlns='{C}' call='{call}'/>", g)
    await alice.iq("set", f"<end xmlns='{C}' call='{call2}'/>", g)
    e, m = await bob.entry(g, lambda e, m: m.find(f"{{{C}}}ended[@call='{call2}']") is not None, "end")
    assert e.get("actor") == alice.bare
    await bob.fails("item-not-found", "set", f"<join xmlns='{C}' device='{bob.id}' session='{b}' call='{call2}'/>", g)
    # Both calls are in the archive
    assert len([1 for m in await carol.archive() if m.find(f"{{{C}}}started") is not None]) == 2


async def test_calls_membership(who, _):
    """Removal, change of rights, removed device, deleted group"""
    alice, bob, carol = await who("alice", "a.test").setup(), await who("bob", "b.test").setup(), await who("carol", "b.test").setup()
    dave = await who("dave", "a.test").setup()
    g = await group_of(alice, bob, carol, policy="send='admin'")
    for who_ in (dave,):
        await who_.fails("item-not-found", "get", f"<call xmlns='{C}'/>", g)
        await who_.fails("item-not-found", "set", f"<join xmlns='{C}' device='{who_.id}' session='{'1' * 32}'/>", g)
    # In an announcement group, members can listen but not start
    await bob.fails("forbidden", "set", f"<join xmlns='{C}' device='{bob.id}' session='{'1' * 32}'/>", g)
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
        await carol.fails("item-not-found", "set", f"<join xmlns='{C}' device='{carol.id}' session='{'5' * 32}'/>", g)
        ep = await alice.commit(g)
        await bob.at_epoch(g, ep)
        # Bob's device is removed from his account
        t.cancel()
        bob2 = await who("bob", "b.test", "laptop").setup(first=False)
        await bob2.iq("set", f"<remove-device xmlns='{M}' device='{bob.id}'/>")
        await news_of(alice, g, "left", b, 4)
        await bob.fails("forbidden", "set", f"<join xmlns='{C}' device='{bob.id}' session='{'6' * 32}'/>", g, "not-in-mls-group")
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
    await carol.fails("item-not-found", "set", f"<join xmlns='{C}' device='{carol.id}' session='{'7' * 32}'/>", g)
    # A device that its account removes now gets no Remove in the new group, but has to go as well
    await bob2.iq("set", f"<remove-device xmlns='{M}' device='{bob.id}'/>")
    await alice.start(g)
    await alice.commit(g)
    await news_of(alice, g, "left", b, 3)
    await renew((alice, a), (carol, c))
    await carol.fails("forbidden", "set", f"<join xmlns='{C}' device='{carol.id}' session='{'7' * 32}'/>", g, "not-in-mls-group")
    await carol.rejoin(g)
    await alice.at_epoch(g, carol.epoch(g))
    await renew((alice, a), (carol, c))
    # From now on, a Remove counts again
    await alice.change(g, f"<remove jid='{carol.bare}'/>")
    await news_of(alice, g, "left", c, 2)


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
    await alice.groups()
    _, r = await alice.join_call(g, a, f" call='{call}'")
    assert set(in_call(r)) == {a, b}
    # Bob does not report back, Alice does
    left = asyncio.create_task(news_of(alice, g, "left", b))
    while not left.done():
        await asyncio.sleep(1)
        await alice.join_call(g, a, f" call='{call}'")
    await left


async def test_calls_media(who, _):
    """Real audio through a real LiveKit server, encrypted with keys from MLS"""
    import numpy as np
    from livekit import rtc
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
            options = rtc.E2EEOptions(key_provider_options=rtc.KeyProviderOptions(ratchet_window_size=0, failure_tolerance=-1))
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
        await alice.iq("set", f"<end xmlns='{C}' call='{call}'/>", g)
        await asyncio.wait_for(bob.gone.wait(), 5)
    finally:
        for t in tasks:
            t.cancel()
        for d in (alice, bob, carol):
            if hasattr(d, "room"):
                await d.room.disconnect()
