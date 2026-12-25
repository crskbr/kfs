#!/usr/bin/env python3
"""End-to-end test: several real kfs processes on this machine, with real mounts.

    cargo build && python3 tests/e2e.py [scenario ...]

Everything lives in a temporary folder and is unmounted and removed afterwards.
"""
import hashlib, json, os, pathlib, shutil, signal, subprocess, sys, tempfile, time, traceback
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = os.environ.get("KFS_BIN", str(ROOT / "target/debug/kfs"))
TMP = pathlib.Path(tempfile.mkdtemp(prefix="kfs-e2e-")).resolve()
MB = 1 << 20
FORCE_UNMOUNT = ["/sbin/umount", "-f"] if sys.platform == "darwin" else ["fusermount3", "-u", "-z"]


class Node:
    def __init__(self, pool, name, *args, mount=False):
        self.name, self.args, self.dir = name, list(args), pool.dir / name
        self.home, self.mnt = (self.dir / d for d in ("home", "mnt"))
        self.files = self.home / "files"
        self.files.mkdir(parents=True, exist_ok=True)
        self.mount, self.proc = mount, None
        pool.nodes.append(self)

    def cli(self, *a):
        r = subprocess.run([BIN, "--home", str(self.home), *a], capture_output=True, text=True, timeout=20)
        if r.returncode:
            raise RuntimeError(r.stderr)
        return r.stdout.strip()

    def start(self):
        m = ["--mount", str(self.mnt)] if self.mount else ["--no-mount"]
        cmd = [BIN, "--home", str(self.home), "--pool", "e2e", "start", "--name", self.name,
               "--relay", "none", "--no-discovery", *m, *self.args]
        env = {**os.environ, "KFS_LOG": os.environ.get("KFS_LOG", "error,kfs=debug")}
        self.proc = subprocess.Popen(cmd, stdout=open(self.dir / "log", "a"), stderr=subprocess.STDOUT, env=env)
        until(f"{self.name} starts", lambda: self.status())
        return self

    def status(self):
        try:
            return json.loads(self.cli("--pool", "e2e", "status", "--json"))
        except RuntimeError:
            return None

    def got(self):
        return {p["name"]: p["downloaded"] for p in self.status()["peers"]}

    def stop(self, sig=signal.SIGTERM):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(sig)
            self.proc.wait(20)


def until(what, f, secs=30):
    end = time.time() + secs
    while time.time() < end:
        try:
            if v := f():
                return v
        except OSError:
            pass
        time.sleep(0.2)
    raise AssertionError(f"timed out: {what}")


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(MB):
            h.update(b)
    return h.hexdigest()


class Pool:
    """One scenario: its own pool, nodes and output."""

    def __init__(self, scenario):
        self.scenario, self.dir, self.nodes, self.t0 = scenario, TMP / scenario.__name__, [], time.time()

    def ok(self, msg):
        print(f"  ok {self.scenario.__name__:12} {time.time() - self.t0:5.1f}s  {msg}", flush=True)

    def node(self, name, *args, **kw):
        return Node(self, name, *(args or ("--replicas", "0")), **kw)

    def connect(self, first, *others):
        first.cli("create", "e2e")
        first.start()
        for n in others:
            n.cli("join", first.cli("invite"))
            n.start()

    def run(self):
        try:
            self.scenario(self)
            return True
        except Exception:
            traceback.print_exc()
            return False
        finally:
            for n in self.nodes:
                try:
                    n.stop()
                except Exception:
                    n.proc.kill()
                if n.mount and os.path.ismount(n.mnt):
                    subprocess.run([*FORCE_UNMOUNT, str(n.mnt)])


def holders(n, count):
    """Wait until `count` online peers share something."""
    until("holders known", lambda: sum(p["online"] and p["files"] > 0 for p in n.status()["peers"]) == count)


def merging(t):
    a, b, d = t.node("alice"), t.node("bob"), t.node("dave", mount=True)
    (a.files / "docs").mkdir(parents=True)
    (b.files / "docs").mkdir(parents=True)
    for n in (a, b):
        (n.files / "docs/same.txt").write_text("identical")
    (a.files / "hello.txt").write_text("hello from alice")
    (a.files / "empty").touch()
    (a.files / ".secret").write_text("hidden")
    os.symlink("/etc/passwd", a.files / "leak")
    (b.files / "bob.txt").write_text("hello from bob")
    t.connect(a, b, d)
    until("merged listing", lambda: sorted(os.listdir(d.mnt)) == ["bob.txt", "docs", "empty", "hello.txt"])
    t.ok("folders merge into one volume; dotfiles and symlinks stay private")
    assert (d.mnt / "hello.txt").read_text() == "hello from alice"
    assert (d.mnt / "bob.txt").read_text() == "hello from bob"
    assert (d.mnt / "empty").read_bytes() == b""
    assert os.listdir(d.mnt / "docs") == ["same.txt"]
    t.ok("files read correctly; identical files are listed once")
    nested = d.mnt / "upload" / "deep" / "note.txt"
    nested.parent.mkdir(parents=True)
    source = d.dir / "source.txt"
    source.write_text("written through mount")
    shutil.copyfile(source, nested)
    c = t.node("carol", mount=True)
    c.cli("join", d.cli("invite"))
    c.start()
    until("nested write reaches another peer", lambda: (c.mnt / "upload/deep/note.txt").read_text() == "written through mount")
    assert nested.read_text() == "written through mount"
    t.ok("writes through a mount sync nested files to another peer and read back")
    try:
        (d.mnt / "hello.txt").unlink()
    except OSError:
        pass
    else:
        raise AssertionError("deleted another peer's file")
    payload = os.urandom(3 * MB + 17)
    source.write_bytes(payload)
    subprocess.run(["/bin/cp", str(source), str(d.mnt / "copy.bin")], check=True)
    assert (d.mnt / "copy.bin").read_bytes() == payload
    until("copy publishes", lambda: (c.mnt / "copy.bin").read_bytes() == payload)
    (d.mnt / "copy.bin").rename(d.mnt / "renamed.bin")
    assert (d.mnt / "renamed.bin").read_bytes() == payload
    (d.mnt / "renamed.bin").unlink()
    d.stop()
    d.start()
    until("nested copy survives remount", lambda: nested.read_text() == "written through mount")
    t.ok("large copies, rename, removal, remote protection and remount")
    (b.files / "hello.txt").write_text("bob's newer version")
    until("conflict", lambda: any("conflict" in n for n in os.listdir(d.mnt)))
    until("newest wins", lambda: (d.mnt / "hello.txt").read_text() == "bob's newer version")
    old = next(n for n in os.listdir(d.mnt) if "conflict" in n)
    assert (d.mnt / old).read_text() == "hello from alice"
    (b.files / "hello.txt").unlink()
    until("deletion spreads", lambda: (d.mnt / "hello.txt").read_text() == "hello from alice")
    t.ok("conflicting versions both stay readable; edits and deletions spread")
    d.stop()
    assert not os.path.ismount(d.mnt) and d.proc.returncode == 0
    t.ok("clean shutdown unmounts")


def swarming(t):
    a, b, d = t.node("alice"), t.node("bob"), t.node("dave", mount=True)
    big = os.urandom(300 * MB + 12345)
    for n in (a, b):
        (n.files / "big.bin").write_bytes(big)
    t.connect(a, b, d)
    holders(d, 2)
    until("big.bin", lambda: (d.mnt / "big.bin").exists())
    with open(d.mnt / "big.bin", "rb") as f:
        f.seek(200 * MB + 7)
        assert f.read(1000) == big[200 * MB + 7:200 * MB + 1007]
    time.sleep(1.5)  # status refreshes every second
    seek = sum(d.got().values())
    assert 0 < seek < 60 * MB, seek
    t.ok(f"a seek into a 300 MB file fetched only {seek / MB:.0f} MB")
    start = time.time()
    assert sha(d.mnt / "big.bin") == hashlib.sha256(big).hexdigest()
    dt = time.time() - start
    time.sleep(1.5)
    got = d.got()
    assert got["alice"] > 30 * MB and got["bob"] > 30 * MB, got
    t.ok(f"one read swarmed {got['alice'] / MB:.0f} MB from alice + {got['bob'] / MB:.0f} MB from bob, {300 / dt:.0f} MB/s")


def crashing(t):
    a, b, d = t.node("alice"), t.node("bob", mount=True), t.node("dave", mount=True)
    big = os.urandom(400 * MB)
    for n in (a, b):
        (n.files / "big.bin").write_bytes(big)
    t.connect(a, b, d)
    holders(d, 2)
    until("big.bin", lambda: (d.mnt / "big.bin").exists())
    h, start = hashlib.sha256(), time.time()
    with open(d.mnt / "big.bin", "rb") as f:
        h.update(f.read(20 * MB))
        b.stop(signal.SIGKILL)
        while x := f.read(MB):
            h.update(x)
    dt = time.time() - start
    assert h.digest() == hashlib.sha256(big).digest()
    time.sleep(1.5)
    got = d.got()
    assert 0 < got["bob"] < 380 * MB, got
    assert dt < 25, dt
    t.ok(f"killing bob mid-read (after {got['bob'] / MB:.0f} MB from bob) did not break the read: {dt:.1f}s in total")
    b.start()
    until("bob remounts over the dead mount", lambda: (b.mnt / "big.bin").stat().st_size == len(big))
    (b.files / "after.txt").write_text("back again")
    until("bob is heard again", lambda: (d.mnt / "after.txt").read_text() == "back again")
    t.ok("a crashed member restarts, replaces its dead mount and shares again")


def replicating(t):
    a, c, d = t.node("alice"), t.node("carol", "--replicas", "2"), t.node("dave", mount=True)
    (a.files / "precious.txt").write_text("only alice had this")
    t.connect(a, d)
    until("precious visible", lambda: (d.mnt / "precious.txt").exists())
    c.cli("join", d.cli("invite"))  # invited by someone other than the creator
    c.start()
    until("carol replicates", lambda: "replicated" in (c.dir / "log").read_text(), 40)
    time.sleep(3)
    a.stop(signal.SIGKILL)
    until("alice is seen offline", lambda: not next(p for p in d.status()["peers"] if p["name"] == "alice")["online"], 45)
    assert (d.mnt / "precious.txt").read_text() == "only alice had this"
    assert d.got()["alice"] == 0
    t.ok("a file outlives its owner going offline, and any member can invite")


def snapshots(t):
    a, b = t.node("alice"), t.node("bob", mount=True)
    (a.files / "note").write_text("original")
    (b.files / "local").write_text("mine")
    t.connect(a, b)
    until("both indexed", lambda: a.status()["files"] == 2)
    a.cli("tag", "v1")
    until("tag arrives", lambda: "v1" in b.cli("tag"))
    (a.files / "note").write_text("new version")
    (b.files / "local").write_text("changed")
    until("live edit", lambda: (b.mnt / "note").read_text() == "new version")
    b.cli("checkout", "v1")
    until("snapshot", lambda: (b.mnt / "note").read_text() == "original" and
          (b.mnt / "local").read_text() == "mine")
    for operation in [lambda: (b.mnt / "new").mkdir(), lambda: (b.mnt / "local").unlink(),
                      lambda: (b.mnt / "local").write_text("bad")]:
        try:
            operation()
        except OSError:
            continue
        raise AssertionError("snapshot was writable")
    try:
        b.cli("checkout", "missing")
    except RuntimeError:
        assert b.cli("tag").startswith("* v1")
    else:
        raise AssertionError("unknown tag succeeded")
    b.stop()
    b.start()
    assert (b.mnt / "local").read_text() == "mine"
    b.cli("checkout", "HEAD")
    until("live again", lambda: (b.mnt / "local").read_text() == "changed")
    (b.mnt / "new").mkdir()
    t.ok("shared tag, read-only restart and writable HEAD")


def tag_replication(t):
    creator, replica = t.node("creator"), t.node("replica", "--replicas", "2")
    (creator.files / "history.txt").write_text("historical content")
    (creator.files / "empty").touch()
    t.connect(creator)
    until("history indexed", lambda: creator.status()["files"] == 2)
    creator.cli("tag", "v1")
    (creator.files / "history.txt").unlink()
    (creator.files / "empty").unlink()
    until("live file gone", lambda: creator.status()["files"] == 0)
    replica.cli("join", creator.cli("invite"))
    replica.start()
    until("replica pins tag", lambda: "replicated tag" in (replica.dir / "log").read_text(), 40)
    creator.stop()
    replica.stop()
    replica.start()
    assert "v1" in replica.cli("tag")

    newcomer = t.node("newcomer", mount=True)
    newcomer.cli("join", replica.cli("invite"))
    newcomer.start()
    until("tag is available from replica", lambda: "v1" in newcomer.cli("tag"), 40)
    newcomer.cli("checkout", "v1")
    until("historical content restored", lambda: (newcomer.mnt / "history.txt").read_text() == "historical content", 40)
    assert (newcomer.mnt / "empty").read_bytes() == b""
    t.ok("replica pins a deleted file and serves its history to a fresh member")


def tag_deletion(t):
    creator = t.node("creator")
    replica = t.node("replica", "--replicas", "2")
    checkout = t.node("checkout", mount=True)
    (creator.files / "history.txt").write_text("historical content")
    t.connect(creator, replica, checkout)
    until("history indexed", lambda: creator.status()["files"] == 1)
    creator.cli("tag", "v1")
    until("replica pinned", lambda: "replicated tag" in (replica.dir / "log").read_text(), 40)
    until("checkout knows tag", lambda: "v1" in checkout.cli("tag"))
    try:
        replica.cli("tag", "--delete", "v1")
    except RuntimeError as e:
        assert "creator" in str(e)
    else:
        raise AssertionError("non-creator deleted a tag")

    replica.stop()
    checkout.cli("checkout", "v1")
    (creator.files / "history.txt").write_text("live content")
    creator.cli("tag", "--delete", "v1")
    until("deletion arrives", lambda: "v1" not in checkout.cli("tag").splitlines()[1:])
    assert (checkout.mnt / "history.txt").read_text() == "historical content"
    checkout.cli("checkout", "HEAD")
    until("live HEAD", lambda: (checkout.mnt / "history.txt").read_text() == "live content")
    try:
        checkout.cli("checkout", "v1")
    except RuntimeError as e:
        assert "unknown tag" in str(e)
    else:
        raise AssertionError("deleted tag could still be checked out")

    replica.start()
    until("offline replica learns deletion", lambda: "v1" not in replica.cli("tag"))
    replica.stop()
    replica.start()
    assert "v1" not in replica.cli("tag")
    creator.cli("tag", "v1")
    until("name reused", lambda: "v1" in checkout.cli("tag"))
    creator.cli("tag", "-d", "v1")
    until("second deletion", lambda: "v1" not in checkout.cli("tag"))
    t.ok("creator-only deletion, offline replica, active checkout and name reuse")


def every_pool(t):
    """Plain `kfs start`. Without discovery, so tests never touch the public pool."""
    a, b = t.node("alice"), t.node("bob")
    (a.files / "note").write_text("from alice")
    t.connect(a)
    log, mnt = b.dir / "log", b.dir / "kfs"
    env = {**os.environ, "HOME": str(b.dir)}  # default mounts go to ~/kfs

    def start():
        b.proc = subprocess.Popen([BIN, "--home", str(b.home), "start", "--relay", "none", "--no-discovery"],
                                  stdout=open(log, "a"), stderr=subprocess.STDOUT, env=env)
        until("supervisor holds its lock", lambda: (b.home / "start.lock").exists())

    def pools():
        try:
            return sorted(s["pool"] for s in json.loads(b.cli("status", "--json")))
        except RuntimeError:
            return []

    try:
        start()
        time.sleep(1)
        assert "running kfs" in b.cli("join", a.cli("invite"))
        until("joined pool mounts itself", lambda: (mnt / "e2e/note").read_text() == "from alice")
        t.ok("a pool joined while kfs runs is mounted and synced")
        (mnt / "blocked").mkdir()
        (mnt / "blocked/file").touch()
        b.cli("create", "blocked")
        b.cli("create", "second")
        until("second pool mounts", lambda: os.path.ismount(mnt / "second"))
        until("failure is reported", lambda: "is not empty" in log.read_text())
        assert (mnt / "e2e/note").read_text() == "from alice"
        (mnt / "blocked/file").unlink()
        until("failed pool is retried", lambda: os.path.ismount(mnt / "blocked"), 45)
        until("all pools in status", lambda: pools() == ["blocked", "e2e", "second"])
        t.ok("a failing pool leaves the others alone and recovers")
        try:
            b.cli("start", "--no-discovery", "--no-mount")
        except RuntimeError as e:
            assert "already running" in str(e)
        else:
            raise AssertionError("second supervisor started")
        b.stop()
        assert b.proc.returncode == 0 and not any(os.path.ismount(p) for p in mnt.iterdir())
        assert "kfs start" in b.cli("create", "third")
        start()
        until("known pools start", lambda: pools() == ["blocked", "e2e", "second", "third"])
        b.stop()
        assert not any(os.path.ismount(p) for p in mnt.iterdir())
        t.ok("restart brings up every known pool; shutdown unmounts them all")
    finally:
        b.stop()
        for p in mnt.iterdir() if mnt.exists() else []:
            if os.path.ismount(p):
                subprocess.run([*FORCE_UNMOUNT, str(p)])


def linux_files(t):
    """What FUSE has to get right by itself, where macOS relies on its NFS client."""
    a, b = t.node("alice"), t.node("bob", mount=True)
    (a.files / "remote.txt").write_text("from alice")
    t.connect(a, b)
    until("remote file", lambda: (b.mnt / "remote.txt").read_text() == "from alice")
    path = b.mnt / "work.txt"
    with open(path, "w+") as f:
        f.write("draft")
        f.flush()
        path.rename(b.mnt / "moved.txt")
        f.write(" two")
        f.flush()
        assert (b.mnt / "moved.txt").read_text() == "draft two"
        (b.mnt / "moved.txt").unlink()
        f.write(" three")
        f.seek(0)
        assert f.read() == "draft two three" and os.fstat(f.fileno()).st_size == 15
    assert not (b.mnt / "moved.txt").exists()
    t.ok("open files survive rename and deletion")
    for _ in range(2):
        with open(path, "a") as f:
            f.write("line\n")
    os.truncate(path, 7)
    assert path.read_text() == "line\nli"
    (b.mnt / "new.txt").write_text("replacement")
    os.replace(b.mnt / "new.txt", path)
    assert path.read_text() == "replacement"
    t.ok("append, truncate and atomic replace")
    for operation in [lambda: open(b.mnt / "remote.txt", "a"), lambda: os.replace(path, b.mnt / "remote.txt"),
                      lambda: os.symlink("x", b.mnt / "link"), lambda: os.link(path, b.mnt / "hard")]:
        try:
            operation()
        except OSError:
            continue
        raise AssertionError("operation should have been refused")
    t.ok("files of others stay read-only; links are refused")
    (b.mnt / "many").mkdir()
    names = {f"file-{i:04}" for i in range(1500)}
    for n in names:
        (b.files / "many" / n).write_text(n)
    until("large folder", lambda: set(os.listdir(b.mnt / "many")) == names)
    assert {e.name: e.stat().st_size for e in os.scandir(b.mnt / "many")} == dict.fromkeys(names, 9)
    out = subprocess.run(["ls", "-a", str(b.mnt / "many")], capture_output=True, text=True, check=True).stdout
    assert set(out.split()) == names | {".", ".."}
    (b.mnt / "many").rename(b.mnt / "renamed")
    (b.mnt / "many").mkdir()
    assert os.listdir(b.mnt / "many") == [] and len(os.listdir(b.mnt / "renamed")) == 1500
    assert shutil.disk_usage(b.mnt).free > 0
    t.ok("large folders list completely and can be renamed; free space is reported")
    (a.files / "slow.bin").write_bytes(os.urandom(8 * MB))
    until("slow.bin", lambda: (b.mnt / "slow.bin").exists())
    a.proc.send_signal(signal.SIGSTOP)
    try:
        cat = subprocess.Popen(["cat", str(b.mnt / "slow.bin")], stdout=subprocess.DEVNULL)
        time.sleep(1)
        assert cat.poll() is None, "read finished without its only source"
        cat.send_signal(signal.SIGINT)
        cat.wait(3)
    finally:
        a.proc.send_signal(signal.SIGCONT)
    t.ok("Ctrl-C ends a read that waits for the network")
    with open(path):
        b.stop()
        assert b.proc.returncode == 0 and not os.path.ismount(b.mnt)
    t.ok("shutdown detaches the volume while a file is open")


SCENARIOS = [every_pool, snapshots, merging, swarming, crashing, replicating, tag_replication, tag_deletion]
if sys.platform == "linux":
    SCENARIOS.append(linux_files)
if __name__ == "__main__":
    chosen = [s for s in SCENARIOS if len(sys.argv) < 2 or s.__name__ in sys.argv[1:]]
    pools = [Pool(s) for s in chosen]
    with ThreadPoolExecutor() as ex:
        passed = all(list(ex.map(Pool.run, pools)))
    if not passed:
        sys.exit(f"FAILED; logs kept in {TMP}")
    if not any(os.path.ismount(n.mnt) for p in pools for n in p.nodes):
        shutil.rmtree(TMP)
    print("all passed")
