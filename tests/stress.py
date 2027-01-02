#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Lose storage and overwrite many files quickly, with real pools. Run after cargo build.

    python3 tests/stress.py [scenario ...]

Separate from e2e.py because these take minutes. Scenarios run one at a time.
--quick leaves out the ones that only run nightly, to keep the run on each push short.
upgrade needs PUDDLE_PREVIOUS, a puddle built from the last release. The newer scenarios take
their random choices from PUDDLE_STRESS_SEED, which they print.
"""
import contextlib, hashlib, pathlib, struct, subprocess, tempfile
import json, os, random, shutil, signal, sys, threading, time

from concurrent.futures import ThreadPoolExecutor

from e2e import BIN, BUILT, MB, Pool, TMP, sealed, until
from e2e import Skip, Volume, knows, need_volume, past_ids, sha, wire_str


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
    # The first file may have been in the copy of the list or not. It is in the work folder either way.
    until("all have encrypted copies again", lambda: verified(a)["verified"] == 3, 120)
    t.ok("files that only the work folder still had were shared again")


def only_copies_listed(t):
    """An editor with nobody else loses its store while it runs. Its list, which it still writes, has
    all files, but their only contents are in the work folder."""
    a, _, _ = setup(t, [], files=5, size=100_000)
    until("the files are shared", lambda: a.status()["files"] == 5 and a.status()["unindexed"] == 0, 60)
    delete(a.home / "blobs")
    until("alice ends", lambda: a.proc.poll() is not None, 120)
    a.start()
    until("all have encrypted copies again", lambda: (s := verified(a))["verified"] == 5 and not s["missing"], 60)
    until("all count as shared", lambda: (s := a.status())["files"] == 5 and s["unindexed"] == 0, 30)
    t.ok("files that the list knew and only the work folder had were encrypted again")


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


def random_for(t):
    seed = int(os.environ.get("PUDDLE_STRESS_SEED", os.environ.get("GITHUB_RUN_NUMBER", "1")))
    print(f"  {t.name} seed {seed}", flush=True)
    return random.Random(seed)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def exported(n):
    """Leave offline so every byte has to come from this device."""
    n.stop()
    n.cli("leave", "--force", "--files-to", str(n.dir))
    root = n.dir / "e2e (left puddle)"
    return {str(p.relative_to(root)): sha(p) for p in root.rglob("*") if p.is_file()}


def check_files(n, want):
    got = exported(n)
    bad = sorted(p for p in got.keys() | want.keys() if got.get(p) != want.get(p))
    assert not bad, f"{n.name}: {len(bad)} missing, extra or wrong files: {bad[:5]}"


def clone(t, n, label):
    """A stopped device's home again under another name, to look into it without changing it."""
    copy = t.node(label)
    copy.binary = n.binary
    shutil.copytree(n.home, copy.home, dirs_exist_ok=True)
    return copy


def check_restored(t, n, want, old):
    """Restore one older version of many files, alone, from what this device stores itself.
    `old` maps a path to the place of the version in its history and the expected hash."""
    for other in t.nodes:
        other.stop()
    copy = clone(t, n, f"{n.name}-restored").start()
    for path, (at, _) in old.items():
        copy.cli("restore", path, past_ids(copy, path)[at][0])
    check_files(copy, {**want, **{path: h for path, (_, h) in old.items()}})


def show(t):
    """What each device that runs reports about itself, for the log of a failed run."""
    for n in t.nodes:
        if n.proc and n.proc.poll() is None and (s := n.status()):
            print(f"    {n.name}: files {s['files']}, unindexed {s['unindexed']}, cached {s['cached']}, short {s['copies']}", flush=True)


def copies(nodes, count):
    for n in nodes:
        s = n.status()
        if not s or s["files"] != count or s["unindexed"] or s["copies"]["short_bytes"] != 0:
            return False
    return True


def mac_client(n):
    sock = next(pathlib.Path(n.extra_env["PUDDLE_SOCKET_DIR"]).glob("*.sock"))
    return contextlib.closing(Volume(str(sock)))


def read_saves(n, want):
    """Read every save, including any whose background download is waiting to retry."""
    if sys.platform != "darwin":
        got = {p.name: sha(p) for p in n.mnt.iterdir() if not p.name.startswith(".")}
        assert got == want, f"{n.name}: files differ from the last saves"
        return
    with mac_client(n) as v:
        entries = v.list(v.hello()[2].id)
        assert entries.keys() == want.keys(), entries.keys() ^ want.keys()
        for name, item in entries.items():
            err, data = v.read(item.id)
            assert not err and digest(data) == want[name], (n.name, name, err)


def move_or_delete(n, name, new):
    # The work folder imports saves. Only the file system records renames and deletions.
    if sys.platform != "darwin":
        if new:
            (n.mnt / name).rename(n.mnt / new)
        else:
            (n.mnt / name).unlink()
        return
    with mac_client(n) as v:
        root = v.hello()[2].id
        path = struct.pack(">Q", root) + wire_str(name)
        if new:
            err, _ = v.call(7, path + struct.pack(">Q", root) + wire_str(new))
        else:
            err, item = v.lookup(root, name)
            assert not err, (name, err)
            err, _ = v.call(6, path + struct.pack(">QB", item.id, 0))
        assert not err, (name, new, err)


def flapping(t):
    """Only alice stays up. Both editors keep saving while the other three devices crash."""
    rng = random_for(t)
    with contextlib.ExitStack() as stack:
        a, b = editors = [t.node(name, flags=[], mount=True) for name in ("alice", "bob")]
        if sys.platform == "darwin":
            for n in editors:
                folder = stack.enter_context(tempfile.TemporaryDirectory(dir="/private/tmp"))
                n.extra_env.update(PUDDLE_TEST_NO_ATTACH="1", PUDDLE_SOCKET_DIR=folder)
        a.create("--mode", "replicate", "--replicas", "4").start()
        t.admit(a, b)
        boxes = [t.admit(a, t.node(name, flags=[]), "storage") for name in ("box1", "box2")]
        def save_address(n):
            n.hears("alice").stop()
            n.start().hears("alice")
        with ThreadPoolExecutor(3) as workers:
            list(workers.map(save_address, (b, *boxes)))
        if sys.platform != "darwin":
            for n in editors:
                n.wait_mounted()
        # Every device holds these before the crashes begin. Alice deletes one in each outage.
        # Only a file that was shared has a version to restore.
        shared = {f"shared-{r:02}": f"shared {r} ".encode() * rng.randint(10, 500) for r in range(12)}
        want = {}
        for name, data in shared.items():
            ((a.work if sys.platform == "darwin" else a.mnt) / name).write_bytes(data)
            want[name] = digest(data)
        until("the shared files everywhere", lambda: copies(editors, len(want))
              and all(held(a, n) == len(want) for n in ("bob", "box1", "box2")), 40)
        def save(n, r):
            for i in range(15):
                name = f"{n.name}-{15*r+i}"
                for j in range(3):
                    data = f"{name} {j} ".encode() * rng.randint(10, 500)
                    root = n.work if sys.platform == "darwin" else n.mnt
                    (root / name).write_bytes(data)
                want[name] = digest(data)
                if i % 3 != 2:
                    new = name + "-moved" if i % 3 else None
                    move_or_delete(n, name, new)
                    value = want.pop(name)
                    if new:
                        want[new] = value
        start = time.monotonic()
        victims = []
        for r in range(12):
            if not victims:
                victims = [b, *boxes]
                rng.shuffle(victims)
            # End with a simultaneous outage. Every returning device must
            # rebuild its view from disk and the one surviving peer.
            down = (victims.pop(),) if r < 11 else (b, *boxes)
            # An editor about to die saves just before, the others while it is gone.
            for n in editors:
                if n in down:
                    save(n, r)
            for victim in down:
                victim.stop(signal.SIGKILL)
            move_or_delete(a, f"shared-{r:02}", None)
            del want[f"shared-{r:02}"]
            for n in editors:
                if n not in down:
                    save(n, r)
            time.sleep(rng.uniform(.1, .6))
            for victim in down:
                victim.start()
                # A killed process can leave status.json and a stale mount behind.
                until(f"{victim.name} restarted", lambda: (s := victim.status()) and s["pid"] == victim.proc.pid and s["role"])
                if victim.mount and sys.platform != "darwin":
                    victim.wait_mounted()
            time.sleep(max(0, start + 4.7 * (r + 1) - time.monotonic()))
        t.ok("14 crashes during 1080 saves, 120 renames and 132 deletions")
        try:
            until("both file lists", lambda: all(n.status()["files"] == len(want) for n in editors), 25)
            # Before reading, which would fetch what background copying had not brought. A copy
            # whose source was just killed is left alone for 60 s before it is tried again.
            until("four copies", lambda: copies(editors, len(want)), 90)
        except AssertionError:
            show(t)
            raise
        for n in editors:
            read_saves(n, want)
        for n in t.nodes:
            report = verified(n)
            assert report["ok"] and report["verified"] >= len(want), (n.name, report)
        check_restored(t, a, want, {name: (0, digest(data)) for name, data in shared.items()})
        for n in editors:
            check_files(n, want)
        t.ok("both editors hold the last saves, all four devices verified, deleted shared files restore")


def disk_full(t):
    """The box runs out of space during a burst and catches up without another save."""
    rng = random_for(t)
    mac = sys.platform == "darwin"
    # A real small disk: an image on a Mac, memory on Linux where sudo asks nothing.
    real = mac or subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
    if not real:
        if not knows("PUDDLE_TEST_VOLUME"):
            raise Skip("needs a small disk or the debug volume hook")
        print("  disk_full has no sudo for a small disk: the space is simulated", flush=True)
    a = t.node("alice", flags=[]).create("--mode", "replicate", "--replicas", "3").start()
    b = t.admit(a, t.node("bob", flags=[]))
    box = t.node("box", flags=["--cache", "200M"])
    if mac:
        image = t.dir / "small.dmg"
        subprocess.run(["hdiutil", "create", "-quiet", "-size", "420m", "-fs", "HFS+", str(image)], check=True)
        box.work.rmdir()
        subprocess.run(["hdiutil", "attach", "-quiet", "-nobrowse", "-mountpoint", str(box.home), str(image)], check=True)
    elif real:
        subprocess.run(["sudo", "-n", "mount", "-t", "tmpfs", "-o",
                        f"size=420m,mode=700,uid={os.getuid()},gid={os.getgid()}", "tmpfs", str(box.home)], check=True)
    try:
        t.admit(a, box, "storage")
        want = {}
        def save(i, r):
            name = f"file-{i}"
            data = f"{i} {r} ".encode() + rng.randbytes(4096)
            (a.work / name).write_bytes(data)
            want[name] = digest(data)
        for i in range(300):
            save(i, 0)
        until("initial copies", lambda: copies((a, b), 300) and held(a, "box") == 300, 40)
        first = dict(want)
        if real:
            # Leave less than the store's 256 MiB reserve.
            filler = box.home / "filler"
            with filler.open("wb") as f:
                while shutil.disk_usage(box.home).free > 248 * MB:
                    f.write(bytes(MB))
        else:
            box.hears("alice").stop()
            # The hook sets volume pressure. The hard reserve uses
            # statvfs directly, so also cap copies at the first batch.
            box.flags = ["--cache", "1M"]
            box.extra_env["PUDDLE_TEST_VOLUME"] = f"{420 * MB},{248 * MB}"
            box.start()
        for i in range(300):
            for r in range(1, 4):
                save(i, r)
        until("copies blocked by the full disk", lambda: box.status()["no_room"] and a.status()["copies"]["short_bytes"])
        t.ok("the box cannot take the new versions")
        if real:
            filler.unlink()
        else:
            box.stop()
            box.flags = ["--cache", "200M"]
            del box.extra_env["PUDDLE_TEST_VOLUME"]
            box.start()
        until("all versions replicated", lambda: copies((a, b), 300) and not box.status()["no_room"]
              and held(a, "box") >= 600 and held(a, "bob") >= 600, 45)
        report = verified(box)
        assert report["ok"] and report["verified"] >= 600, report
        check_restored(t, b, want, {name: (-1, h) for name, h in first.items()})
        with ThreadPoolExecutor(2) as workers:
            list(workers.map(lambda n: check_files(n, want), (a, b)))
        t.ok("all 300 last saves survived and all 300 first versions restore")
    finally:
        if mac:
            try:
                box.cleanup()
            finally:
                if subprocess.run(["hdiutil", "detach", str(box.home)], capture_output=True).returncode:
                    subprocess.run(["hdiutil", "detach", "-force", str(box.home)], check=True)
        elif real:
            try:
                box.cleanup()
            finally:
                subprocess.run(["sudo", "-n", "umount", str(box.home)], check=True)


def saved_copy(t, n, label):
    """Inspect an offline copy with leave, keeping the original for another restart."""
    n.stop()
    return exported(clone(t, n, label))


def upgrade(t):
    """Move a whole pool forward, one editor back, then forward again."""
    if not os.environ.get("PUDDLE_PREVIOUS"):
        raise Skip("needs PUDDLE_PREVIOUS")
    previous = str(TMP / "bin/previous")
    shutil.copy2(os.environ["PUDDLE_PREVIOUS"], previous)
    rng = random_for(t)
    a, b, box = nodes = [t.node(name, flags=[]) for name in ("alice", "bob", "box")]
    for n in nodes:
        n.binary = previous
    (a.work / "docs").mkdir()
    original = {p: rng.randbytes(2000) for p in ("docs/note", "shared.txt", "offline")}
    for p, data in original.items():
        (a.work / p).write_bytes(data)
    a.create("--mode", "replicate", "--replicas", "3").start()
    t.admit(a, b)
    t.admit(a, box, "storage")
    until("previous release has three copies", lambda: copies((a, b), 3))
    snapshot = a.run("snapshot", "--help").returncode == 0
    if snapshot:
        a.cli("snapshot", "before")
        until("snapshot shared", lambda: "before" in b.cli("snapshot").split())
    b.stop()
    (a.work / "docs/note").write_bytes(b"second")
    (a.work / "shared.txt").write_bytes(b"alice")
    until("both edits indexed", lambda: past_ids(a, "docs/note") and past_ids(a, "shared.txt"))
    (b.work / "shared.txt").write_bytes(b"bob")
    b.start().hears("alice")
    until("both sides of the conflict", lambda: copies((a, b), 4))
    history = {p: past_ids(a, p) for p in original}
    assert history["docs/note"] and history["shared.txt"], history
    def members(n):
        return sorted((p["id"], p["name"], p["role"]) for p in n.status()["peers"])
    before = {n: members(n) for n in nodes}
    for n in nodes:
        n.stop()
    want = saved_copy(t, b, "baseline")
    assert {h for p, h in want.items() if p.startswith("shared")} == {digest(b"alice"), digest(b"bob")}, want
    assert want["docs/note"] == digest(b"second") and want["offline"] == digest(original["offline"])
    (a.work / "draft").write_bytes(b"saved while stopped")
    want["draft"] = digest(b"saved while stopped")
    for n in nodes:
        n.binary = BIN
    a.start()
    # All three addresses changed. An unused invite supplies alice's new address.
    bridge = t.node("bridge").join(a.invite("reader"))
    for n in (b, box):
        path = n.home / "config.json"
        cfg = json.loads(path.read_text())
        cfg["peers"] = json.loads((bridge.home / "config.json").read_text())["peers"]
        path.write_text(json.dumps(cfg))
        n.start().hears("alice")
    def check(n):
        assert members(n) == before[n]
        assert {p: past_ids(n, p) for p in original} == history
        if snapshot:
            assert "before" in n.cli("snapshot").split()
    until("offline edit replicated", lambda: copies((a, b), 5))
    report = verified(box)
    assert members(box) == before[box] and report["ok"] and report["verified"] >= 5, report
    check(a)
    check(b)
    assert saved_copy(t, b, "upgraded") == want
    b.start().hears("alice")
    t.ok("files, conflict, history, members and offline edit survived upgrade")
    (a.work / "draft").write_bytes(b"after upgrade")
    want["draft"] = digest(b"after upgrade")
    until("new edit replicated", lambda: past_ids(b, "draft") and copies((a, b), 5))
    draft_history = past_ids(a, "draft")
    for binary, label in ((previous, "downgraded"), (BIN, "again")):
        b.stop()
        b.binary = binary
        b.start().hears("alice")
        check(b)
        assert past_ids(b, "draft") == draft_history
        # A save on this version reaches the other editor, which stayed on the new one.
        name = f"from-{label}"
        (b.work / name).write_text(label)
        want[name] = digest(label.encode())
        until(f"alice has {name}", lambda: copies((a, b), len(want)))
        assert saved_copy(t, b, label) == want
        t.ok(f"{label}: every file exported intact")
    for n in t.nodes:
        n.stop()
    # Every version in the history still opens, not only its entry.
    for path, versions in history.items():
        got = set()
        for i, (version, _) in enumerate(versions):
            old = clone(t, b, f"old-{path.replace('/', '-')}-{i}")
            old.binary = BIN
            old.start()
            old.cli("restore", path, version)
            files = exported(old)
            got.add(files.pop(path))
            assert files == {p: h for p, h in want.items() if p != path}, (path, files)
        first = digest(original[path])
        if path == "docs/note":
            assert got == {first}, (path, got)
        elif path == "shared.txt":
            assert first in got and got <= {first, digest(b"alice"), digest(b"bob")}, (path, got)
    check_files(a, want)
    t.ok("every version in the history restores, and alice has every file")


def big_file_overwritten(t):
    """Crash during replication, then read back every version from the other editor."""
    rng = random_for(t)
    a = t.node("alice", flags=[])
    path = a.work / "movie"
    a.create("--mode", "replicate", "--replicas", "3").start()
    box = t.admit(a, t.node("box", flags=[]), "storage")
    b = t.admit(a, t.node("bob", flags=[]))
    def versions(n):
        return json.loads(n.cli("history", "movie", "--json"))["versions"]
    a.hears("bob").hears("box")
    # Persist both addresses before killing the only writer.
    a.stop()
    a.start().hears("bob")
    with path.open("wb") as f:
        # Exercise chunk reuse within the movie as well as across saves.
        block = rng.randbytes(40 * MB)
        for _ in range(5):
            f.write(block)
    hashes = {path.stat().st_size: sha(path)}
    until("both destinations copying", lambda: all(n.status()["cached"] for n in (b, box)))
    for i in range(4):
        with path.open("r+b") as f:
            f.seek(rng.randrange(190) * MB)
            f.write(rng.randbytes(4 * MB))
            f.seek(0, os.SEEK_END)
            f.write(rng.randbytes(MB))
        size = path.stat().st_size
        hashes[size] = sha(path)
        if i == 1:
            a.stop(signal.SIGKILL)
            a.start()
        if i == 0:
            # A local history entry can still be unpublished. Wait for the other
            # devices to hold it before crashing during the next save.
            until("two durable versions", lambda: versions(b)[0]["size"] == size
                  and held(a, "box") == held(a, "bob") == 2, 50)
    until("all versions copied", lambda: versions(b)[0]["size"] == size and versions(b) == versions(a)
          and copies((a, b), 1) and held(a, "box") == held(a, "bob") == len(versions(b)), 50)
    history = versions(b)
    sizes = {v["size"] for v in history}
    assert {200 * MB, 201 * MB, 204 * MB} <= sizes and len(sizes) == len(history), history
    assert verified(box)["ok"]
    for n in (a, b, box):
        n.stop()
    def restore(item):
        i, v = item
        # No other device is running. Restore from bob's encrypted chunks alone.
        old = t.node(f"restore-{i}", flags=[])
        shutil.copytree(b.home, old.home, dirs_exist_ok=True)
        old.start()
        old.cli("restore", "movie", v["version"])
        check_files(old, {"movie": hashes[v["size"]]})
    with ThreadPoolExecutor(3) as workers:
        current = workers.submit(check_files, a, {"movie": hashes[size]})
        list(workers.map(restore, enumerate(history[1:])))
        current.result()
    check_files(b, {"movie": hashes[size]})
    t.ok(f"verified the last save and restored {len(history)-1} complete older versions")


def burst_mounted(t, files=200, rounds=10):
    """Read through bob's mount while alice saves in place and by atomic replacement."""
    need_volume()
    rng = random_for(t)
    a = t.node("alice", flags=[], mount=True).create("--mode", "replicate", "--replicas", "2").start().wait_mounted()
    b = t.admit(a, t.node("bob", flags=[], mount=True)).wait_mounted()
    d = a.mnt / "burst"
    d.mkdir()
    names = [f"n{i:04}.txt" for i in range(files)]
    allowed = {name: set() for name in names}
    last = {}
    def write(r):
        for name in names:
            data = f"{name} round {r} ".encode() * rng.randint(1, 400)
            last[name] = digest(data)
            allowed[name].add(last[name])
            path = d / name
            if r % 2:
                tmp = d / f".{name}.tmp"
                tmp.write_bytes(data)
                os.replace(tmp, path)
            else:
                path.write_bytes(data)
    write(0)
    first = {f"burst/{name}": (-1, h) for name, h in last.items()}
    # This deliberately changes more than the mass-overwrite limit.
    a.cli("overwrites", "allow")
    remote = b.mnt / "burst"
    until("bob reads the initial files", lambda: all(sha(remote / p) == last[p] for p in names), 40)
    stop = threading.Event()
    reader = random.Random(rng.getrandbits(64))
    def read():
        count = 0
        while not stop.is_set():
            name = reader.choice(names)
            got = sha(remote / name)
            assert got in allowed[name], f"{name}: a torn or empty read ({got})"
            count += 1
        return count
    with ThreadPoolExecutor(1) as worker:
        reads = worker.submit(read)
        try:
            for r in range(1, rounds):
                write(r)
        finally:
            stop.set()
        count = reads.result()
    assert count, "no concurrent reads"
    until("both mounts have every last save", lambda: copies((a, b), files)
          and all(sha(root / p) == last[p] for root in (d, remote) for p in names), 45)
    want = {f"burst/{name}": h for name, h in last.items()}
    check_restored(t, b, want, first)
    for n in (a, b):
        check_files(n, want)
    t.ok(f"{files * rounds} mounted saves, {count} complete reads, first versions restore")


ALL = [chunks_removed, chunks_removed_restart, store_removed, editor_store_removed, list_restored,
       only_copies, only_copies_listed, server_gone, false_copies, burst, burst_killed, burst_shared,
       flapping, disk_full, upgrade, big_file_overwritten, burst_mounted]
# These run in nightly.yml: with them the job on each push would pass 15 minutes.
NIGHTLY = [flapping, disk_full, upgrade, big_file_overwritten, burst_mounted]

if __name__ == "__main__":
    names = [a for a in sys.argv[1:] if a != "--quick"]
    unknown = set(names) - {s.__name__ for s in ALL}
    if unknown:
        sys.exit(f"no such scenario: {' '.join(sorted(unknown))}")
    todo = [s for s in ALL if (s.__name__ in names if names else "--quick" not in sys.argv or s not in NIGHTLY)]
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
