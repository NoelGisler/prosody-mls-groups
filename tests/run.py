"""python3 run.py [--prosody 'command'] [--native path] [--client path] [--storage sql|internal] [test ...]"""
import argparse, asyncio, inspect, os, re, shutil, sys, tempfile, time, traceback
import harness, tests


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("--prosody", default="prosody")
    p.add_argument("--native", required=True)
    p.add_argument("--client", required=True)
    p.add_argument("--storage", default="sql")
    p.add_argument("--extra", default="", help="additional global configuration")
    p.add_argument("--shared-http", action="store_true", help="serve user host and component under one HTTP host")
    p.add_argument("--livekit", help="path of livekit-server, for the test with real media (needs the Python packages livekit and numpy)")
    p.add_argument("--push", action="store_true", help="test push notifications with mod_cloud_notify, which is part of Prosody 13")
    p.add_argument("--keep", action="store_true")
    p.add_argument("tests", nargs="*")
    a = p.parse_args()
    a.native = os.path.abspath(a.native)
    all_tests = {n[5:]: f for n, f in inspect.getmembers(tests, inspect.iscoroutinefunction) if n.startswith("test_")}
    chosen = {n: all_tests[n] for n in a.tests or all_tests}
    for name, given, option in (("calls_media", a.livekit, "--livekit"), ("direct_calls_push", a.push, "--push")):
        if not given and not a.tests:
            del chosen[name]
            print(f"skip  {name} (needs {option})")
    users = [f"{u}-{n.replace('_', '-')}" for n in chosen for u in ("alice", "bob", "carol", "dave")]
    root = tempfile.mkdtemp(prefix="mlstest-")
    harness.mls = harness.Mls(a.client)
    servers = {h: harness.Server(h, root, users, a.storage, a.prosody.split(), a.native, a.extra, a.shared_http, a.push) for h in ("a.test", "b.test")}
    harness.livekit = harness.LiveKit(root, a.livekit)
    await harness.livekit.start()
    for s in servers.values():
        s.start()
    failed, clients = [], []

    async def run(name, f):
        t = time.time()
        
        def who(u, h, r="phone"):
            clients.append(harness.Device(f"{u}-{name.replace('_', '-')}@{h}", r))
            return clients[-1]

        try:
            await f(who, servers)
            print(f"ok    {name} ({time.time() - t:.1f} s)", flush=True)
        except Exception as e:
            failed.append(name)
            print(f"FAIL  {name}: {e!r}\n" + "".join(traceback.format_exc().splitlines(True)[-14:]), flush=True)

    # Tests that restart a server run alone, after the others
    alone = {n for n in chosen if n.startswith("restart")}
    try:
        await asyncio.gather(*(run(n, f) for n, f in chosen.items() if n not in alone))
        for n in sorted(alone):
            await run(n, chosen[n])
        for s in servers.values():
            for line in s.problems():
                print(f"{s.host}: {line}")
                failed.append("log")
    finally:
        for s in servers.values():
            s.stop()
        harness.livekit.stop()
    print(f"{len(chosen) - len([f for f in failed if f != 'log'])} of {len(chosen)} passed, {harness.Device.fetched} objects fetched by HTTP; logs: {root}")
    if not failed and not a.keep:
        shutil.rmtree(root)
    sys.exit(bool(failed))

asyncio.run(main())
