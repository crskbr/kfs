#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Lose storage and overwrite many files quickly, with real pools. Run after cargo build.

    python3 tests/stress.py [scenario ...]

Separate from e2e.py because these take minutes. Scenarios run one at a time.
"""
import json, os, random, shutil, signal, sys, threading, time

from e2e import BIN, BUILT, MB, Pool, TMP, sealed, until


def verified(n):
    return json.loads(n.run("verify", "--json").stdout)


def data_files(n):
    return sorted((n.home / "blobs/data").glob("*.data"))


def delete(folder):
    """A running puddle deletes and adds files in it at the same time."""
    while folder.exists():
        shutil.rmtree(folder, ignore_errors=True)


def held(a, name):
    return (a.peer(name) or {}).get("files")


def setup(t, boxes, files=20, size=MB, copies=2, **env):
    a = t.node("alice", flags=[])
    want = {f"f{i:03}.bin": os.urandom(size + i) for i in range(files)}
    for p, d in want.items():
        (a.work / p).write_bytes(d)
    a.extra_env.update(env)
    a.create("--mode", "replicate", "--replicas", str(copies)).start()
    out = []
    for name in boxes:
        b = t.node(name, flags=[])
        b.extra_env.update(env)
        t.admit(a, b, "storage")
        out.append(b)
    return a, out, want


# Without the waits that keep a real pool from acting on news that others have not heard yet.
HASTY = {"PUDDLE_TEST_STORAGE_WAIT_SECS": "5", "PUDDLE_TEST_RECENT_SECS": "2", "PUDDLE_TEST_NOT_COUNTED_SECS": "10"}


def lets_go(a, *more):
    """Have an editor keep nothing that others have. An unstable one would wait for a full disk."""
    a.cli("set", "--offload", "on", *more)


def chunks_removed(t):
    """Somebody deletes the encrypted files on a storage box while it runs."""
    a, (box,), want = setup(t, ["box"])
    until("box holds all", lambda: box.status()["files"] == 20 and box.status()["cached"] >= 20 * MB, 60)
    until("alice knows", lambda: held(a, "box") == 20)
    for f in data_files(box):
        f.unlink()
    t0 = time.time()
    try:
        until("alice stops counting the lost copies", lambda: held(a, "box") == 0 or len(data_files(box)) == 20, 120)
        t.ok(f"noticed after {time.time() - t0:.0f}s")
    except AssertionError as e:
        t.ok(f"NOT NOTICED in 120 s: alice counts {held(a, 'box')} files on box, short {a.status()['copies']}, damaged {box.status()['damaged']}")
        raise
    until("box fetched them again", lambda: verified(box)["verified"] == 20, 120)
    t.ok(f"repaired after {time.time() - t0:.0f}s")


def chunks_removed_restart(t):
    """The same while the box is stopped."""
    a, (box,), want = setup(t, ["box"])
    until("box holds all", lambda: box.status()["cached"] >= 20 * MB, 60)
    box.stop()
    for f in data_files(box):
        f.unlink()
    box.start()
    t0 = time.time()
    until("box has them again", lambda: len(data_files(box)) == 20 and verified(box)["verified"] == 20, 120)
    t.ok(f"repaired after {time.time() - t0:.0f}s")


def store_removed(t):
    """The whole blob folder goes: while stopped, then while running."""
    a, (box,), want = setup(t, ["box"])
    until("box holds all", lambda: box.status()["cached"] >= 20 * MB, 60)
    box.stop()
    delete(box.home / "blobs")
    try:
        box.start()
        until("box has them again", lambda: verified(box)["verified"] == 20, 120)
        t.ok("a stopped box that lost its store copies everything again")
    except AssertionError:
        print("\n".join(box.log.read_text().splitlines()[-15:]))
        raise
    delete(box.home / "blobs")
    t0 = time.time()
    try:
        until("alice stops counting them, they return or the box ends", lambda: box.proc.poll() is not None or held(a, "box") == 0 or len(data_files(box)) == 20, 120)
        t.ok(f"noticed after {time.time() - t0:.0f}s")
        # A pool run alone ends, for systemd or Docker to start it again.
        until("running box ends or recovers", lambda: box.proc.poll() is not None or verified(box)["verified"] == 20, 120)
        if box.proc.poll() is not None:
            box.start()
        until("box copies everything again", lambda: verified(box)["verified"] == 20, 120)
        t.ok(f"a running box that lost its store has everything after {time.time() - t0:.0f}s")
    finally:
        print("\n".join(box.log.read_text().splitlines()[-8:]))


def editor_store_removed(t):
    """An editor loses its blob folder while stopped, then while running. Nothing it wrote is lost."""
    a, (box,), want = setup(t, ["box"], copies=3)
    b = t.admit(a, t.node("bob", flags=[]))
    until("three copies", lambda: a.status()["copies"]["short_bytes"] == 0, 120)
    b.stop()
    delete(b.home / "blobs")
    b.start()
    until("bob lists all", lambda: b.status()["files"] == 20, 60)
    t.ok("an editor that lost its store starts again")
    (b.work / "after.txt").write_bytes(b"after")
    until("its new file spreads", lambda: a.status()["files"] == 21 and box.status()["files"] == 21, 60)
    until("bob has copies again", lambda: verified(b)["verified"] == 21, 120)
    (b.work / "last.txt").write_bytes(b"last")
    delete(b.home / "blobs")
    until("bob ends or recovers", lambda: b.proc.poll() is not None or verified(b)["verified"] == 22, 120)
    if b.proc.poll() is not None:
        b.start()
    until("all have all", lambda: all(n.status()["files"] == 22 for n in (a, b)) and verified(b)["verified"] == 22, 120)
    t.ok("a file added just before the store went is still there")


def list_restored(t):
    """An editor is killed and loses its store before the copy of its file list has the latest files."""
    a, (box,), want = setup(t, ["box"])
    until("the box has all", lambda: a.status()["copies"]["short_bytes"] == 0 and box.status()["files"] == 20, 120)
    until("the copy is written", lambda: (a.home / "filelist.bin").exists(), 30)
    # Saves the address of the box.
    a.stop()
    a.start().hears("box")
    late = os.urandom(MB)
    (a.work / "late.bin").write_bytes(late)
    a.settled()
    until("the box has the late file", lambda: a.status()["copies"]["short_bytes"] == 0 and box.status()["files"] == 21, 60)
    a.stop(signal.SIGKILL)
    delete(a.home / "blobs")
    # As when its readable copy had given way already. Alice would share it again from there.
    (a.work / "late.bin").unlink(missing_ok=True)
    # The first start finds nobody who could know the list, and ends before anybody does. The box is
    # only held, since without discovery a restart would part them for good.
    box.proc.send_signal(signal.SIGSTOP)
    try:
        a.start()
        until("alice has the old list", lambda: a.status()["files"] == 20, 30)
        (a.work / "meanwhile.bin").write_bytes(late[:1000])
        until("the new file is listed", lambda: a.status()["files"] == 21, 30)
        time.sleep(5)
        a.stop()
    finally:
        box.proc.send_signal(signal.SIGCONT)
    a.start()
    until("the late file is back", lambda: a.status()["files"] == 22, 90)
    until("alice has copies again", lambda: a.status()["copies"]["short_bytes"] == 0 and verified(a)["verified"] == 22, 120)
    assert verified(box)["verified"] == 22, "the box dropped files that the restored list did not name"
    t.ok("the list that the box had kept brought back the files that the copy did not have")


def only_copies(t):
    """An editor with nobody else is killed and loses its store, with files that it shared since the
    copy of its list was made. They are still in its work folder, and are all there is of them."""
    a, _, _ = setup(t, [], files=1, size=1000)
    until("the first file is shared", lambda: a.status()["files"] == 1 and a.status()["unindexed"] == 0, 60)
    until("the copy is written", lambda: (a.home / "filelist.bin").exists(), 30)
    late = {"new.bin": os.urandom(5000), "changed.bin": os.urandom(6000)}
    (a.work / "changed.bin").write_bytes(b"before the change")
    a.settled()
    for name, data in late.items():
        (a.work / name).write_bytes(data)
    a.settled()
    until("they are listed", lambda: a.status()["files"] == 3, 30)
    a.stop(signal.SIGKILL)
    delete(a.home / "blobs")
    for restart in range(2):
        a.start()
        # Killed again before it has shared anything.
        if restart == 0:
            a.stop(signal.SIGKILL)
    until("the files are shared again", lambda: (s := a.status())["files"] == 3 and s["unindexed"] == 0, 60)
    for name, data in late.items():
        # A copy gives way after a minute, once the pool has its version.
        try:
            assert (a.work / name).read_bytes() == data, f"{name} is not what was written"
        except FileNotFoundError:
            pass
    # The first file may have been in the copy of the list or not. Without its encrypted copy
    # it is missing then, and stays in the work folder.
    until("they have encrypted copies again",
          lambda: (v := verified(a))["verified"] >= 2 and v["verified"] + v["missing"] == 3 and not v["corrupt"], 120)
    t.ok("files that only the work folder still had were shared again")


def server_gone(t):
    """One of two boxes disappears for good; a third takes over. Then a second disappears."""
    a, (b1, b2), want = setup(t, ["box1", "box2"], **HASTY)
    lets_go(a)
    until("two boxes have all", lambda: all(len(data_files(b)) == 20 for b in (b1, b2)), 120)
    until("the editor keeps nothing", lambda: not data_files(a), 120)
    t.ok("the editor let go of its copies")
    b1.stop(signal.SIGKILL)
    shutil.rmtree(b1.home)
    b3 = t.node("box3", flags=[])
    b3.extra_env.update(HASTY)
    t.admit(a, b3, "storage")
    until("two copies again", lambda: len(data_files(b3)) == 20 and verified(b3)["verified"] == 20, 180)
    t.ok("a new box took over from the survivor")
    b2.stop(signal.SIGKILL)
    shutil.rmtree(b2.home)
    until("box3 verifies all", lambda: verified(b3)["verified"] == 20, 60)
    t.ok("everything survived two dead servers, one after the other")


def false_copies(t):
    """An editor drops its copies because two boxes have them, while one of those lost its files."""
    a, boxes, want = setup(t, ["box1", "box2"], copies=3, **HASTY)
    nodes = (a, *boxes)
    until("three copies", lambda: all(len(data_files(n)) == 20 for n in nodes) and all(held(a, n) == 20 for n in ("box1", "box2")), 120)
    names = {p.name for p in data_files(a)}
    lets_go(a, "--replicas", "2", "--acknowledge-risk")
    for f in data_files(boxes[0]):
        f.unlink()
    fewest, end = 3, time.time() + 150
    while data_files(a) and time.time() < end:
        here = [{p.name for p in data_files(n)} for n in nodes]
        fewest = min(fewest, *(sum(name in files for files in here) for name in names))
        assert fewest >= 2, "a copy was dropped on the word of a box without its files"
        time.sleep(0.2)
    assert not data_files(a), "the editor never let go, so this tested nothing"
    assert all({p.name for p in data_files(b)} == names for b in boxes)
    t.ok("the editor let go only once the box had its files again")


def burst(t, files=1000, rounds=20, kill=False):
    """Overwrite 1000 files again and again. The last contents win everywhere."""
    a = t.node("alice").create("--mode", "replicate", "--replicas", "2").start()
    b = t.admit(a, t.node("bob", flags=[]))
    a.hears("bob")
    b.hears("alice")
    # Saves the address of bob. Without discovery, a kill before that would part them for good.
    a.stop()
    a.start().hears("bob")
    rng = random.Random(1)
    last = {}
    d = a.work / "burst"
    d.mkdir()
    t0 = time.time()
    for r in range(rounds):
        for i in range(files):
            p = d / f"n{i:04}.txt"
            data = f"{i} round {r} ".encode() * rng.randint(1, 400)
            if r % 2:
                tmp = d / f".n{i:04}.tmp"
                tmp.write_bytes(data)
                os.replace(tmp, p)
            else:
                p.write_bytes(data)
            last[p.name] = data
        if kill and r == rounds // 2:
            a.stop(signal.SIGKILL)
            a.start()
    t.ok(f"{files * rounds} writes in {time.time() - t0:.1f}s")
    a.stop(signal.SIGKILL) if kill else None
    a.start() if kill else None
    t1 = time.time()
    until("alice indexed all", lambda: a.status()["unindexed"] == 0 and a.status()["files"] == files, 300)
    t.ok(f"indexed after {time.time() - t1:.1f}s")
    until("bob has all", lambda: b.status()["files"] == files and a.status()["copies"]["short_bytes"] == 0, 300)
    t.ok(f"replicated after {time.time() - t1:.1f}s")
    a.stop()
    b.stop()
    b.cli("leave", "--force")
    found = {}
    for p in b.dir.rglob("n[0-9]*.txt"):
        found[p.name] = p.read_bytes()
    bad = [n for n in last if found.get(n) != last[n]]
    assert not bad, f"{len(bad)} files are missing or wrong on bob: {bad[:5]}"
    t.ok("bob saved the last contents of every file")


def burst_killed(t):
    """The same, with the writer killed in the middle and at the end."""
    burst(t, kill=True)


def burst_shared(t, files=200, rounds=15):
    """Two editors overwrite the same files at once while the storage box keeps dying."""
    a, (box,), _ = setup(t, ["box"], files=0, copies=3)
    b = t.admit(a, t.node("bob", flags=[]))
    a.hears("bob").hears("box")
    for n in (b, box):
        n.hears("alice").stop()  # Saves the address of alice, which stays the same.
        n.start().hears("alice")
    wrote, last = {}, {}
    def write(node):
        rng = random.Random(node.name)
        for r in range(rounds):
            for i in range(files):
                name = f"s{i:03}.txt"
                data = f"{node.name} {i} round {r} ".encode() * rng.randint(1, 3000)
                (node.work / name).write_bytes(data)
                wrote.setdefault((node.name, name), set()).add(data)
                last[node.name, name] = data
            time.sleep(rng.random() * 2)
    writers = [threading.Thread(target=write, args=(n,)) for n in (a, b)]
    for w in writers:
        w.start()
    while any(w.is_alive() for w in writers):
        time.sleep(2)
        box.stop(signal.SIGKILL)
        box.start()
    t.ok(f"{2 * files * rounds} writes")
    quiet = lambda n: n.status()["unindexed"] == 0 and n.status()["copies"]["short_bytes"] == 0
    def settled():
        """Nothing changes for a while: conflict copies also come after the last save."""
        seen = set()
        for _ in range(10):
            seen |= {n.status()["files"] for n in (a, b)}
            if len(seen) > 1 or not (quiet(a) and quiet(b)):
                return False
            time.sleep(1)
        return True
    until("everything is shared", settled, 300)
    until("box is whole", lambda: verified(box)["ok"], 60)
    saved = []
    for n in (a, b):
        n.stop()
        n.cli("leave", "--force")
        assert not n.home.exists() or not any(n.home.iterdir()), f"left behind: {list(n.home.iterdir())}"
        saved.append({p.name: p.read_bytes() for p in n.dir.rglob("s[0-9]*.txt")})
    apart = {p for p in saved[0].keys() | saved[1].keys() if saved[0].get(p) != saved[1].get(p)}
    assert not apart, f"the editors have {len(saved[0])} and {len(saved[1])} files, and disagree on {sorted(apart)[:5]}"
    for i in range(files):
        name = f"s{i:03}.txt"
        ever = wrote["alice", name] | wrote["bob", name]
        shown = [d for p, d in saved[0].items() if p.startswith(name[:-4])]
        assert name in saved[0] and all(d in ever for d in shown), f"{name} has contents that nobody wrote"
        assert any(last[n, name] in shown for n in ("alice", "bob")), f"the last save of {name} is gone"
    t.ok(f"both editors have the same {len(saved[0])} files, and none is torn")


ALL = [chunks_removed, chunks_removed_restart, store_removed, editor_store_removed, list_restored, only_copies, server_gone, false_copies, burst, burst_killed, burst_shared]

if __name__ == "__main__":
    names = sys.argv[1:]
    todo = [s for s in ALL if not names or s.__name__ in names]
    os.makedirs(os.path.dirname(BIN), exist_ok=True)
    shutil.copy2(BUILT, BIN)
    failed = []
    for s in todo:
        print(f"== {s.__name__}", flush=True)
        if Pool(s).run() is False:
            failed.append(s.__name__)
    if failed:
        sys.exit(f"failed: {' '.join(failed)}; logs in {TMP}")
    shutil.rmtree(TMP, ignore_errors=True)
