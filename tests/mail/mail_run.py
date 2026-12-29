"""python3 mail_run.py --native ../../xmpp_mls.so [--mlsclient PATH] [--prosody 'command'] [--storage sql|internal] [--push] [scenario ...]"""
import argparse, asyncio, inspect, os, shutil, sys, tempfile, time, traceback
import mail_harness as harness, mail_tests as tests


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("--prosody", default="prosody")
    p.add_argument("--native", required=True)
    p.add_argument("--mlsclient", default=os.path.join(os.path.dirname(harness.HERE), "mlsclient/target/release/mlsclient"))
    p.add_argument("--storage", default="sql")
    p.add_argument("--extra", default="", help="additional global configuration")
    p.add_argument("--push", action="store_true", help="test Push Notifications with mod_cloud_notify, which is part of Prosody 13")
    p.add_argument("--keep", action="store_true")
    p.add_argument("tests", nargs="*")
    a = p.parse_args()
    a.native, a.retention = os.path.abspath(a.native), 0.00002  # 1.7 seconds; only counts when a test runs the daily tasks
    all_tests = {n[5:]: f for n, f in inspect.getmembers(tests, inspect.iscoroutinefunction) if n.startswith("test_")}
    chosen = {n: all_tests[n] for n in a.tests or all_tests}
    if not a.push and "push" in chosen and not a.tests:
        del chosen["push"]
        print("skip  push (needs --push)")
    people = ("alice", "bob", "carol", "dave", "erin", "frank")
    root = tempfile.mkdtemp(prefix="mailtest-")
    harness.certs = harness.make_certificates(root)
    harness.upload = harness.Upload(harness.certs)
    harness.harness.mls = harness.harness.Mls(a.mlsclient)
    await harness.upload.start()
    servers = {h: harness.Server(h, root, [f"{u}-{n.replace('_', '-')}" for n in chosen for u in people], a) for h in harness.NAMES}
    for s in servers.values():
        s.start()
    failed = []

    async def run(name, f):
        t = time.time()

        def who(u, h, r="phone"):
            return harness.Mail(f"{u}-{name.replace('_', '-')}@{h}", r)
        try:
            await f(who, servers)
            print(f"ok    {name} ({time.time() - t:.1f} s)", flush=True)
        except Exception as e:
            failed.append(name)
            print(f"FAIL  {name}: {e!r}\n" + "".join(traceback.format_exc().splitlines(True)[-14:]), flush=True)

    # Tests that run the daily tasks or restart a server run alone, after the others
    alone = {n for n in chosen if n.startswith(("late_", "restart"))}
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
    print(f"{len(chosen) - len([f for f in failed if f != 'log'])} of {len(chosen)} passed; logs: {root}")
    if not failed and not a.keep:
        shutil.rmtree(root)
    sys.exit(bool(failed))

asyncio.run(main())
