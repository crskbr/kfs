#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""End-to-end tests for pool format v2: real puddle processes on this machine, with real mounts.

    cargo build && python3 tests/e2e.py [scenario ...]

Everything lives in a temporary folder on disk. It is removed afterwards unless a scenario
failed or something is still mounted, in which case its path is printed.

Environment:
    PUDDLE_BIN         the puddle binary [target/debug/puddle]
    PUDDLE_PREVIOUS    optional second puddle binary for mixed_versions and phone
    PUDDLE_E2E_JOBS    scenarios run at once [one per core and per 2 GB of memory, at least 4]
    PUDDLE_E2E_SLOW    multiplier for every timeout [1, or 3 when CI is set]
    PUDDLE_LOG         the log level puddle runs with [error,puddle=debug]
    PUDDLE_E2E_VOLUME  on macOS, 1 to run the scenarios that mount a pool. They need the Puddle file
                    system extension, so PUDDLE_BIN must be the puddle inside a signed Puddle.app.
                    Otherwise they are reported as skipped.

Every puddle process gets its own HOME inside the temporary folder, and every command
gets its own --home there too, so nothing touches the real ~/.puddle or ~/puddle. The binary is
copied there first, so a build that finishes during the run does not change what is tested.

Files are written into a node's work folder when the node is not mounted: they are
imported and shared, and the readable copy goes away about a minute later. Files
written through a mount are shared the same way.
"""
import base64, errno, hashlib, json, os, pathlib, pty, re, select, shutil, signal, socket, stat, struct, subprocess, sys, tempfile, threading, time, traceback, unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor

# Never let a developer's sign-in key reach a test process.
os.environ.pop("PUDDLE_KEY", None)
ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILT = os.environ.get("PUDDLE_BIN", str(ROOT / "target/debug/puddle"))
# On Linux /tmp is often held in memory, which these files would fill. /var/tmp is on disk.
TMP = pathlib.Path(tempfile.mkdtemp(
    prefix="puddle-e2e-", dir="/var/tmp" if sys.platform == "linux" and "TMPDIR" not in os.environ else None)).resolve()
MB = 1 << 20
SEGMENT = 64 << 10
BIN = str(TMP / "bin/puddle")
POOL = "e2e"
MEMORY = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
# Scenarios mostly wait, so a machine with room for more finishes much sooner.
JOBS = int(os.environ.get("PUDDLE_E2E_JOBS") or max(4, min(os.cpu_count() or 4, MEMORY // (2 << 30))))
SLOW = float(os.environ.get("PUDDLE_E2E_SLOW", "3" if os.environ.get("CI") else "1"))
# Where `puddle start` mounts pools, below the home folder.
ROOT_OF_POOLS = "Library/Puddle" if sys.platform == "darwin" else "puddle"
FORCE_UNMOUNT = ["/sbin/umount", "-f"] if sys.platform == "darwin" else ["fusermount3", "-u", "-z"]
# No room for background copies unless the scenario gives this device a budget.
DEFAULT_FLAGS = ["--cache", "0"]
# What a read-only mount answers to a write.
READ_ONLY = {errno.EROFS, errno.EACCES, errno.EPERM}
CONFLICT = re.compile(r"shared \(conflict [0-9a-f]{8}\)\.txt")
# macOS mounts through the FSKit extension, which only a signed Puddle.app can load.
VOLUME = sys.platform != "darwin" or os.environ.get("PUDDLE_E2E_VOLUME") == "1"


class Skip(Exception):
    """A scenario that cannot run here. Reported as skipped, never as passed."""


def need_volume():
    if not VOLUME:
        raise Skip("needs the Puddle file system extension")


def knows(switch):
    """Whether the puddle under test has a PUDDLE_TEST_ variable. A release build has none that change what it does."""
    return switch.encode() in pathlib.Path(BIN).read_bytes()


def sealed(n):
    """Size of the encrypted copy of n plain bytes: 16 bytes per 64 KiB segment, at least one."""
    return n + 16 * max(1, -(-n // SEGMENT))


def until(what, f, secs=30):
    """Poll f until it returns something true. Errors while waiting are retried."""
    end = time.time() + secs * SLOW
    last = None
    while time.time() < end:
        try:
            if v := f():
                return v
        except (OSError, RuntimeError, ValueError, KeyError, IndexError, StopIteration) as e:
            last = e
        time.sleep(0.2)
    raise AssertionError(f"timed out: {what}" + (f" (last error: {last})" if last else ""))


def listing(root):
    """What a folder shows: every visible path below it, folders with a trailing slash."""
    out = set()
    for dirpath, dirnames, filenames in os.walk(root):
        # macOS keeps folders such as .fseventsd on every disk.
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        prefix = os.path.relpath(dirpath, root)
        prefix = "" if prefix == "." else prefix + "/"
        out.update(prefix + d + "/" for d in dirnames)
        out.update(prefix + f for f in filenames if not f.startswith("."))
    return out


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(MB):
            h.update(b)
    return h.hexdigest()


def gone(p):
    """Not there, or not readable at all (a folder that was never shared here)."""
    try:
        return not os.path.lexists(p)
    except OSError:
        return True


def refuses(fn, errnos=None):
    """Assert fn fails with an OSError, optionally with one of the given errnos."""
    try:
        fn()
    except OSError as e:
        assert errnos is None or e.errno in errnos, f"refused with {e!r}, expected one of {errnos}"
        return e
    raise AssertionError("the operation should have been refused")


def leaks(root, needles):
    """Every (file, needle) where a needle appears in the raw bytes of a file below root."""
    found = []
    for dirpath, _, names in os.walk(root):
        for name in names:
            p = os.path.join(dirpath, name)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            data = pathlib.Path(p).read_bytes()
            found += [(p, n[:32]) for n in needles if n in data]
    return found


class Node:
    """One puddle device: its own home, mount point and log, run as separate processes."""

    def __init__(self, pool, name, flags=DEFAULT_FLAGS, mount=False):
        self.binary = BIN
        self.pool, self.name, self.flags, self.mount = pool, name, list(flags), mount
        self.dir = pool.dir / name
        self.home, self.mnt = self.dir / "home", self.dir / "mnt"
        self.work, self.log = self.home / "work", self.dir / "log"
        self.proc, self.recovery = None, None
        self.extra_env = {}
        # Files put here before the first start are imported when puddle starts.
        self.work.mkdir(parents=True, exist_ok=True)
        pool.nodes.append(self)

    def env(self):
        return {**os.environ, "HOME": str(self.dir), "PUDDLE_LOG": os.environ.get("PUDDLE_LOG", "error,puddle=debug"), **self.extra_env}

    def run(self, *args, input=None):
        return subprocess.run([self.binary, "--home", str(self.home), *args], capture_output=True, text=True,
                              input=input, timeout=120, env=self.env())

    def cli(self, *args, input=None):
        r = self.run(*args, input=input)
        if r.returncode:
            raise RuntimeError(r.stderr.strip() or r.stdout.strip())
        return r.stdout.strip()

    def refusal(self, *args, input=None, contains=""):
        """The error message of a command that must fail, which must contain `contains`."""
        r = self.run(*args, input=input)
        msg = (r.stderr or r.stdout).strip()
        assert r.returncode != 0, f"{self.name}: {args[0]} should have failed, it printed {r.stdout!r}"
        assert contains in msg, f"{self.name}: {args[0]} failed with {msg!r}, expected {contains!r}"
        return msg

    def start(self):
        # PUDDLE_TEST_NO_ATTACH serves the volume's socket without the extension, so it needs no skip.
        if self.mount and not self.extra_env.get("PUDDLE_TEST_NO_ATTACH"):
            need_volume()
        m = ["--mount", str(self.mnt)] if self.mount else ["--no-mount"]
        cmd = [self.binary, "--home", str(self.home), "--pool", POOL, "start", "--relay", "none", "--no-discovery", *m, *self.flags]
        self.proc = subprocess.Popen(cmd, stdout=open(self.log, "a"), stderr=subprocess.STDOUT, env=self.env())
        until(f"{self.name} is running", lambda: self.status() is not None)
        return self

    def status(self):
        try:
            return json.loads(self.cli("--pool", POOL, "status", "--json"))
        except RuntimeError:
            return None

    def peer(self, name):
        return next((p for p in (self.status() or {}).get("peers", []) if p["name"] == name), None)

    def hears(self, name):
        until(f"{self.name} sees {name} online", lambda: self.peer(name)["online"])
        return self

    def loses(self, name):
        """A device that goes away counts as online for 35 more seconds."""
        until(f"{self.name} sees {name} offline", lambda: not self.peer(name)["online"], 50)

    def stop(self, sig=signal.SIGTERM):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(sig)
            self.proc.wait(30)

    def create(self, *policy):
        self.recovery = json.loads(self.cli("create", POOL, "--name", self.name, *policy, "--json"))["recovery"]
        return self

    def invite(self, role="editor", uses=1):
        return self.cli("invite", "--role", role, "--uses", str(uses))

    def join(self, ticket):
        self.cli("join", ticket, "--name", self.name)
        return self

    def wait_role(self, role=None):
        until(f"{self.name} is let in", lambda: (s := self.status()) and s["role"] and (role is None or s["role"] == role))
        return self

    def wait_mounted(self):
        until(f"{self.name} mounts", lambda: os.path.ismount(self.mnt))
        return self

    def settled(self):
        """Wait until changes made here are shared: the scan that sees them comes first, then one
        quiet scan before they are imported."""
        time.sleep(5 * SLOW)
        until(f"{self.name} has shared its changes", lambda: (s := self.status()) and s["unindexed"] == 0)

    def mount_paths(self):
        return [self.mnt, *sorted((self.dir / ROOT_OF_POOLS).glob("*"))]

    def cleanup(self):
        try:
            self.stop()
        except Exception:
            if self.proc:
                self.proc.kill()
                self.proc.wait(30)
        for m in self.mount_paths():
            # A crashed daemon can leave a busy volume. Wait only on this
            # node's temporary mounts, and keep the logs if cleanup fails.
            for delay in (0.2, 0.5, 1, 2):
                if not os.path.ismount(m):
                    break
                try:
                    r = subprocess.run([*FORCE_UNMOUNT, str(m)], capture_output=True, text=True, timeout=10)
                    detail = f"exit {r.returncode}: {r.stderr.strip()}"
                except subprocess.TimeoutExpired:
                    detail = "unmount timed out"
                time.sleep(delay)
            else:
                if os.path.ismount(m):
                    print(f"Still mounted: {m} ({detail})", flush=True)


class Pool:
    """One scenario: its own folder, nodes and output."""

    def __init__(self, scenario):
        self.scenario, self.name = scenario, scenario.__name__
        self.dir, self.nodes, self.t0 = TMP / self.name, [], time.time()
        self.dir.mkdir(parents=True, exist_ok=True)

    def ok(self, msg):
        print(f"  ok {self.name:16} {time.time() - self.t0:5.1f}s  {msg}", flush=True)

    def node(self, name, flags=DEFAULT_FLAGS, mount=False):
        return Node(self, name, flags, mount)

    def admit(self, admin, node, role="editor", uses=1):
        """Invite a device from an admin, join it and start it. Returns once it has the pool's key."""
        node.join(admin.invite(role, uses)).start().wait_role()
        until(f"{node.name} has the pool's key", lambda: not node.status().get("waiting"))
        return node

    def run(self):
        try:
            self.scenario(self)
            return True
        except Skip as e:
            print(f"  skipped {self.name}: {e}", flush=True)
            return None
        except Exception:
            print(f"FAILED {self.name}", flush=True)
            traceback.print_exc()
            return False
        finally:
            for n in self.nodes:
                n.cleanup()


# ---- sharing and editing ----

def mixed_versions(t):
    """The previous binary can host or join, edit both ways, then upgrade in place."""
    new, old = t.node("new"), t.node("old")
    old.binary = str(TMP / "bin/previous")
    (new.work / "busy.txt").write_text("the first version")
    new.create().start()
    t.admit(new, old)
    until("the old device lists the file", lambda: old.cli("history", "busy.txt"))
    until("the first version is shared", lambda: new.status()["unindexed"] == 0)
    (new.work / "busy.txt").write_text("the second version, longer")
    until("there is a version to restore", lambda: past_ids(new, "busy.txt"))
    until("the readable copy may give way", lambda: new.run("restore", "busy.txt").returncode == 0, 90)
    restore_often(new, "busy.txt", 40)
    expected = past_ids(new, "busy.txt")
    until("the old device lists the newest versions", lambda: past_ids(old, "busy.txt")[:30] == expected[:30])
    old.cli("restore", "busy.txt")
    until("a change made there arrives", lambda: past_ids(new, "busy.txt")[1:] == expected)
    old.stop()
    old.binary = BIN
    old.start()
    until("it lists all versions once upgraded", lambda: past_ids(old, "busy.txt")[1:] == expected)
    new.stop()
    old.stop()
    t.ok("a long history does not disturb the previous version, and is complete after its upgrade")
    for old_hosts in [True, False]:
        name = "oldhost" if old_hosts else "newhost"
        host = t.node(name, mount=True)
        guest = t.node(name + "-guest", mount=True)
        old = host if old_hosts else guest
        old.binary = str(TMP / "bin/previous")
        host.create().start().wait_mounted()
        t.admit(host, guest).wait_mounted()
        original = os.urandom(SEGMENT + 11)
        (host.mnt / "shared.bin").write_bytes(original)
        until("guest reads host file", lambda: (guest.mnt / "shared.bin").read_bytes() == original)
        edited = os.urandom(SEGMENT + 31)
        (guest.mnt / "shared.bin").write_bytes(edited)
        until("host reads guest edit", lambda: (host.mnt / "shared.bin").read_bytes() == edited)
        old.stop()
        old.binary = BIN
        old.start().wait_mounted()
        until("upgraded device reads the edit", lambda: (old.mnt / "shared.bin").read_bytes() == edited)
        host.stop()
        guest.stop()
        t.ok(f"{name} shares edits both ways and the old device upgrades in place")


def sharing(t):
    """Writes on one mount reach every other mount, with everything a folder can hold."""
    a = t.node("alice", mount=True).create().start().wait_mounted()
    path = a.cli("path", POOL)
    assert os.path.samefile(path, a.mnt), path
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()
    c = t.admit(a, t.node("carol", mount=True)).wait_mounted()
    m = a.mnt
    (m / "docs/deep/er").mkdir(parents=True)
    (m / "docs/deep/er/note.txt").write_text("nested note")
    (m / "empty.txt").touch()
    (m / "empty-folder").mkdir()
    big = os.urandom(3 * MB + 17)
    (m / "big.bin").write_bytes(big)
    src = a.dir / "outside.txt"
    src.write_text("copied with cp")
    subprocess.run(["/bin/cp", str(src), str(m / "copied.txt")], check=True)
    (m / ".env").write_text("hidden, not private")
    (m / ".DS_Store").write_text("only mine")
    (m / "run.sh").write_text("#!/bin/sh\necho hi\n")
    os.chmod(m / "run.sh", 0o755)
    # Relative to where it is, to a folder, to nothing yet, and through another link.
    (m / "links").mkdir()
    linked = {"links/note": "../docs/deep/er/note.txt", "links/dir": "../docs", "links/later": "not-there", "links/two": "dir/deep/er/note.txt"}
    for name, target in linked.items():
        os.symlink(target, m / name)
    for target in ("/etc/passwd", "../outside", "docs/../../outside"):
        try:
            os.symlink(target, m / "out")
        except PermissionError:
            continue
        raise AssertionError(f"a link to {target} was made")
    shared = {"docs/", "docs/deep/", "docs/deep/er/", "docs/deep/er/note.txt", "empty.txt", "empty-folder/",
              "big.bin", "copied.txt", "run.sh", "links/", "links/dir/"} | linked.keys() - {"links/dir"}
    for n in (b, c):
        until(f"{n.name} sees every file", lambda: listing(n.mnt) == shared)
        assert (n.mnt / "docs/deep/er/note.txt").read_text() == "nested note"
        assert (n.mnt / "empty.txt").read_bytes() == b""
        assert (n.mnt / "empty-folder").is_dir()
        assert (n.mnt / "big.bin").read_bytes() == big
        assert (n.mnt / "copied.txt").read_text() == "copied with cp"
        assert os.stat(n.mnt / "run.sh").st_mode & 0o111, "executable bit lost"
    t.ok("nested folders, empty file and folder, 3 MB file, cp and the executable bit arrive everywhere")
    os.chmod(m / "run.sh", 0o644)
    until("bob receives a mode-only edit", lambda: not (b.mnt / "run.sh").stat().st_mode & 0o111)
    copied = m / "copied.txt"
    old = copied.stat()
    copied.write_text("edited with cp")
    os.utime(copied, ns=(old.st_atime_ns, old.st_mtime_ns))
    until("bob indexes the same-size edit",
          lambda: len(json.loads(b.cli("history", "copied.txt", "--json"))["versions"]) == 2)
    until("bob receives a same-size edit with restored mtime",
          lambda: (b.mnt / "copied.txt").read_text() == "edited with cp")
    t.ok("mode-only changes and same-size edits with restored timestamps arrive")
    for n in (b, c):
        until(f"{n.name} has the dotfile", lambda: (n.mnt / ".env").read_text() == "hidden, not private")
        assert gone(n.mnt / ".DS_Store"), "a system file was shared"
    assert (m / ".DS_Store").read_text() == "only mine"
    t.ok("dotfiles arrive, and system files stay on their own mount")

    for n in (a, b, c):
        for name, target in linked.items():
            path = n.mnt / name
            assert path.is_symlink() and os.readlink(path) == target and path.lstat().st_size == len(target), (n.name, name)
        assert (n.mnt / "links/note").read_text() == (n.mnt / "links/two").read_text() == "nested note"
        assert not (n.mnt / "links/later").exists() and sorted(os.listdir(n.mnt / "links/dir")) == ["deep"]
    (b.mnt / "links/not-there").write_text("now it is")
    until("alice's link leads to bob's new file", lambda: (a.mnt / "links/later").read_text() == "now it is")
    # Replaced the way programs do it, by a link and by a file, and moved with its folder.
    os.symlink("not-there", b.mnt / "links/tmp")
    os.replace(b.mnt / "links/tmp", b.mnt / "links/note")
    until("alice has the new target", lambda: os.readlink(a.mnt / "links/note") == "not-there")
    (a.mnt / "links/note").unlink()
    (a.mnt / "links/note").write_text("not-there")
    until("a file with the same contents is a file", lambda: not (b.mnt / "links/note").is_symlink() and (b.mnt / "links/note").read_text() == "not-there")
    (a.mnt / "links/note").unlink()
    os.symlink("not-there", a.mnt / "links/note")
    until("and a link again", lambda: (b.mnt / "links/note").is_symlink())
    (b.mnt / "links").rename(b.mnt / "docs/links")
    until("moved deeper, a link still is one", lambda: os.readlink(a.mnt / "docs/links/dir") == "../docs")
    (b.mnt / "docs/links").rename(b.mnt / "links")
    until("and back", lambda: (a.mnt / "links/two").read_text() == "nested note")
    # Moved to where it would lead out of the pool, it is not followed.
    (b.mnt / "links/two").unlink()
    (b.mnt / "links/dir").rename(b.mnt / "dir")
    try:
        os.readlink(b.mnt / "dir")
        raise AssertionError("a link out of the pool was followed")
    except PermissionError:
        pass
    (b.mnt / "dir").rename(b.mnt / "links/dir")
    # A trash keeps it as a link too.
    (b.mnt / ".Trash-1000").mkdir()
    subprocess.run(["mv", str(b.mnt / "links/dir"), str(b.mnt / ".Trash-1000/dir")], check=True)
    assert os.readlink(b.mnt / ".Trash-1000/dir") == "../docs"
    until("it is deleted for alice", lambda: not os.path.lexists(a.mnt / "links/dir"))
    subprocess.run(["mv", str(b.mnt / ".Trash-1000/dir"), str(b.mnt / "links/dir")], check=True)
    until("and comes back", lambda: os.readlink(a.mnt / "links/dir") == "../docs")
    a.refusal("share", "links/note", contains="symbolic link")
    shutil.rmtree(b.mnt / "links")
    until("deleting the folder leaves what the links led to", lambda: not (a.mnt / "links").exists()
          and (a.mnt / "docs/deep/er/note.txt").read_text() == "nested note")
    t.ok("symbolic links work on every device, can be changed and moved, and never lead out of the pool")
    shared -= {"links/", "links/dir/"} | linked.keys()
    a.stop()
    assert not os.path.ismount(a.mnt) and a.proc.returncode == 0, "shutdown did not unmount"
    a.start().wait_mounted()
    until("alice's view survives a remount", lambda: shared <= listing(a.mnt)
          and (a.mnt / "big.bin").read_bytes() == big)
    assert (a.mnt / ".DS_Store").read_text() == "only mine"
    t.ok("a remount keeps everything, and a clean shutdown unmounts")


def editing(t):
    """Members edit, rename, delete and atomically replace each other's files."""
    a = t.node("alice", mount=True).create().start().wait_mounted()
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()

    def reads(node, rel, want):
        until(f"{node.name} reads {rel!r} as {want[:20]!r}", lambda: (node.mnt / rel).read_text() == want)

    (a.mnt / "docs").mkdir()
    (a.mnt / "docs/notes.txt").write_text("v1 by alice")
    (a.mnt / "docs/old.txt").write_text("delete me")
    (a.mnt / "keep").mkdir()
    (a.mnt / "keep/x.txt").write_text("untouched")
    reads(b, "docs/notes.txt", "v1 by alice")
    t.ok("bob reads what alice wrote")

    (b.mnt / "docs/notes.txt").write_text("v2 by bob")
    reads(a, "docs/notes.txt", "v2 by bob")
    with open(b.mnt / "docs/notes.txt", "a") as f:
        f.write("\nappended by bob")
    reads(a, "docs/notes.txt", "v2 by bob\nappended by bob")
    t.ok("bob edits and appends; alice sees both")

    os.rename(b.mnt / "docs/notes.txt", b.mnt / "docs/renamed.txt")
    until("alice sees the file rename", lambda: gone(a.mnt / "docs/notes.txt") and (a.mnt / "docs/renamed.txt").exists())
    os.rename(b.mnt / "docs", b.mnt / "papers")
    until("alice sees the folder rename", lambda: (a.mnt / "papers/renamed.txt").exists() and gone(a.mnt / "docs"))
    reads(a, "papers/renamed.txt", "v2 by bob\nappended by bob")
    t.ok("bob renames a file and a whole folder; alice sees both")

    (b.mnt / "papers/old.txt").unlink()
    until("alice sees the deletion", lambda: gone(a.mnt / "papers/old.txt"))
    (a.mnt / "papers/renamed.txt").write_text("v3 by alice")
    reads(b, "papers/renamed.txt", "v3 by alice")
    t.ok("bob deletes a file; alice then edits right after and bob sees it")

    tmp = a.mnt / "papers/.renamed.txt.swp"
    tmp.write_text("atomic save")
    os.replace(tmp, a.mnt / "papers/renamed.txt")
    assert gone(a.mnt / "papers/.renamed.txt.swp"), "the temporary file was left behind"
    reads(a, "papers/renamed.txt", "atomic save")
    reads(b, "papers/renamed.txt", "atomic save")
    assert gone(b.mnt / "papers/.renamed.txt.swp"), "a temporary dotfile was shared"
    t.ok("atomic save (temporary dotfile, then rename over the document) arrives intact")

    def git(n, *args):
        r = subprocess.run(["git", "-c", "safe.directory=*", "-c", "user.name=t", "-c", "user.email=t@example.com",
                            "-C", str(n.mnt / "repo"), *args], capture_output=True, text=True,
                           # Or `git status` rewrites the index, and a delete that has not seen that does not win.
                           env={**n.env(), "GIT_OPTIONAL_LOCKS": "0"})
        if r.returncode:
            raise RuntimeError(f"git {args[0]}: {r.stdout}{r.stderr}")
        return r.stdout.strip()

    (a.mnt / "repo").mkdir()
    git(a, "init", "-q")
    os.symlink("code.txt", a.mnt / "repo/link")
    for i in range(3):
        (a.mnt / "repo/code.txt").write_text(f"version {i}")
        git(a, "add", ".")
        git(a, "commit", "-qm", f"commit {i}")
    head = git(a, "rev-parse", "HEAD")
    until("bob has the repository", lambda: git(b, "rev-parse", "HEAD") == head and not git(b, "status", "--porcelain")
          and git(b, "fsck", "--full") is not None, 60)
    (b.mnt / "repo/code.txt").write_text("by bob")
    git(b, "commit", "-qam", "from bob")
    head = git(b, "rev-parse", "HEAD")
    until("alice has bob's commit", lambda: git(a, "rev-parse", "HEAD") == head and not git(a, "status", "--porcelain")
          and git(a, "fsck", "--full") is not None, 60)
    everything = lambda n: sorted(str(p.relative_to(n.mnt)) for p in (n.mnt / "repo").rglob("*"))
    until("both have the same and nothing is waiting", lambda: a.status()["unindexed"] == b.status()["unindexed"] == 0
          and a.status()["files"] == b.status()["files"] and everything(a) == everything(b))
    assert not [p for p in everything(a) if "(conflict" in p], everything(a)
    shutil.rmtree(b.mnt / "repo")
    try:
        until("alice sees all of it go", lambda: gone(a.mnt / "repo"))
    except AssertionError as e:
        raise AssertionError(f"{e}; left on alice: {everything(a)}, on bob: {everything(b)}")
    t.ok("a git repository works on both sides, and can be deleted")

    os.truncate(b.mnt / "papers/renamed.txt", 6)
    reads(a, "papers/renamed.txt", "atomic")
    (b.mnt / "from-bob.txt").write_text("bob makes a file")
    reads(a, "from-bob.txt", "bob makes a file")
    os.unlink(a.mnt / "from-bob.txt")
    until("bob sees alice delete bob's file", lambda: gone(b.mnt / "from-bob.txt"))
    t.ok("truncate, a new file made by bob and deleted by alice; both directions hold")

    want = {"papers/", "papers/renamed.txt", "keep/", "keep/x.txt"}
    for n in (a, b):
        until(f"{n.name} shows the final tree", lambda: listing(n.mnt) == want)
        assert (n.mnt / "keep/x.txt").read_text() == "untouched"
    t.ok("both mounts agree on the final tree after every step")


# ---- conflicts and deletions ----

def conflicts(t):
    """Edits made while two devices were apart: both survive, and deleting one resolves it.

    Only one device restarts in each round. puddle picks a new port on every start, and without
    discovery a device can only be found at the address its peers already know. So bob is
    stopped, alice keeps running and edits through her mount, and bob's own edit goes into his
    work folder while he is stopped. It is imported when he starts, and that is an edit made
    without seeing alice's. Bob's start is the only restart, so the two find each other again.
    """
    a = t.node("alice", mount=True).create().start().wait_mounted()
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()
    (a.mnt / "shared.txt").write_text("base")
    (a.mnt / "doomed.txt").write_text("doomed")
    until("bob has the base", lambda: (b.mnt / "shared.txt").read_text() == "base"
          and (b.mnt / "doomed.txt").read_text() == "doomed")

    # Round one: a concurrent edit to shared.txt.
    b.stop()
    (a.mnt / "shared.txt").write_text("alice's version")
    a.settled()
    (b.work / "shared.txt").write_text("bob's version")
    b.start().wait_mounted()

    def copies(node):
        return [n for n in os.listdir(node.mnt) if CONFLICT.fullmatch(n)]

    until("alice sees a conflict copy", lambda: copies(a))
    until("bob sees a conflict copy", lambda: copies(b))
    until("status reports the conflict", lambda: a.status()["conflicts"] == 1)
    assert isinstance(json.loads(a.cli("pools", "--json"))[0]["low_disk"], bool)
    copy = copies(a)[0]
    assert copies(b) == [copy], (copies(a), copies(b))
    versions = {"alice's version", "bob's version"}
    # Each device keeps its own readable copy of a file it edited for up to a minute (SETTLE),
    # and shows that instead of the pool's version. So the mounts only agree after that.
    started = time.time()
    for n in (a, b):
        until(f"{n.name} reads both versions", lambda: {(n.mnt / "shared.txt").read_text(), (n.mnt / copy).read_text()} == versions, 90)
    assert (a.mnt / "shared.txt").read_text() == (b.mnt / "shared.txt").read_text(), "devices disagree on the plain name"
    t.ok(f"both versions stay readable on both devices after {time.time() - started:.0f}s; the other is named {copy!r}")

    kept = (a.mnt / "shared.txt").read_text()
    (a.mnt / copy).write_text("edited conflict copy")
    until("bob sees the edited copy", lambda: (b.mnt / copy).read_text() == "edited conflict copy")
    assert (b.mnt / "shared.txt").read_text() == kept, "editing one copy changed the other"
    t.ok("editing one copy leaves the other alone")

    (b.mnt / copy).unlink()
    until("the conflict copy is gone everywhere", lambda: not copies(a) and not copies(b))
    until("the plain name stays on both", lambda: (a.mnt / "shared.txt").read_text() == kept
          and (b.mnt / "shared.txt").read_text() == kept)
    until("status clears the conflict", lambda: a.status()["conflicts"] == 0)
    t.ok("deleting the conflict copy resolves it on every device")

    # Round two: alice deletes a file while bob is apart; bob's edit of it, made in his work folder, survives.
    b.stop()
    (a.mnt / "doomed.txt").unlink()
    until("alice's deletion is shared", lambda: gone(a.mnt / "doomed.txt"))
    a.settled()
    (b.work / "doomed.txt").write_text("edited without seeing the delete")
    b.start().wait_mounted()
    until("the edit survives the deletion on bob", lambda: (b.mnt / "doomed.txt").read_text() == "edited without seeing the delete")
    until("the edit survives the deletion on alice", lambda: (a.mnt / "doomed.txt").read_text() == "edited without seeing the delete")
    t.ok("an edit made without seeing a deletion wins over it")

    # Round three: a program has a file open when bob changes it, and writes to it after that.
    (b.mnt / "open.txt").write_text("as alice opened it")
    until("alice has the file", lambda: (a.mnt / "open.txt").read_text() == "as alice opened it")
    fd = os.open(a.mnt / "open.txt", os.O_RDWR)
    try:
        assert os.pread(fd, 100, 0) == b"as alice opened it"
        (b.mnt / "open.txt").write_text("changed by bob")
        until("alice's folder shows bob's change", lambda: (a.mnt / "open.txt").read_text() == "changed by bob", 60)
        assert os.pread(fd, 100, 0) == b"as alice opened it", "the open file changed under its reader"
        os.pwrite(fd, b"AS ALICE", 0)
    finally:
        os.close(fd)
    versions = {"changed by bob", "AS ALICE opened it"}

    def both(node):
        names = [n for n in os.listdir(node.mnt) if n.startswith("open")]
        return len(names) == 2 and {(node.mnt / n).read_text() for n in names} == versions

    for n in (a, b):
        until(f"{n.name} reads both versions of the open file", lambda: both(n), 90)
    t.ok("a write to a file that was open when another device changed it is kept beside that change")


# ---- history ----

def history(t):
    """Versions are listed, an older one can be restored, and deleted files and folders come back."""
    a = t.node("alice", mount=True).create().start().wait_mounted()
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()
    (a.mnt / "history.txt").write_text("version one")  # 11 bytes
    until("bob has version one", lambda: (b.mnt / "history.txt").read_text() == "version one")
    (a.mnt / "history.txt").write_text("version two, longer")  # 19 bytes
    until("bob has version two", lambda: (b.mnt / "history.txt").read_text() == "version two, longer")
    (b.mnt / "history.txt").write_text("version three is the latest")  # 27 bytes
    until("alice has version three", lambda: (a.mnt / "history.txt").read_text() == "version three is the latest")

    versions = json.loads(a.cli("history", "history.txt", "--json"))["versions"]
    current = [v for v in versions if v.get("current")]
    past = {v["size"]: v["version"] for v in versions if not v.get("current")}
    assert [v["size"] for v in current] == [27], versions
    assert 11 in past and 19 in past, versions
    assert "replaced" in a.cli("history", "history.txt")
    t.ok("history lists the current version and the two replaced ones")

    print("  " + b.cli("restore", "history.txt", past[11]))
    until("alice gets version one back", lambda: (a.mnt / "history.txt").read_text() == "version one")
    until("bob gets version one back", lambda: (b.mnt / "history.txt").read_text() == "version one")
    t.ok("an older version is restored by another member")

    (a.mnt / "gone.txt").write_text("gone content, kept for a while")
    until("bob has gone.txt", lambda: (b.mnt / "gone.txt").read_text() == "gone content, kept for a while")
    os.unlink(a.mnt / "gone.txt")
    until("bob sees the deletion", lambda: gone(b.mnt / "gone.txt"))
    deleted = json.loads(b.cli("history", "gone.txt", "--json"))["versions"]
    assert deleted and not any(v.get("current") for v in deleted), deleted
    b.cli("restore", "gone.txt")
    until("a deleted file comes back", lambda: (a.mnt / "gone.txt").read_text() == "gone content, kept for a while")
    t.ok("a deleted file is restored by another member")

    (a.mnt / "folder/sub").mkdir(parents=True)
    (a.mnt / "folder/a.txt").write_text("folder file a")
    (a.mnt / "folder/b.txt").write_text("folder file b")
    (a.mnt / "folder/sub/c.txt").write_text("folder file c")
    until("bob has the folder", lambda: (b.mnt / "folder/sub/c.txt").read_text() == "folder file c")
    shutil.rmtree(a.mnt / "folder")
    until("the folder is gone on bob", lambda: gone(b.mnt / "folder"))
    listed = json.loads(b.cli("history", "folder", "--json"))["files"]
    deleted_paths = sorted(f["path"] for f in listed if f["deleted"])
    assert deleted_paths == ["folder/a.txt", "folder/b.txt", "folder/sub/c.txt"], listed
    print("  " + b.cli("restore", "folder"))
    for n in (a, b):
        until(f"{n.name} has the whole folder back", lambda: (n.mnt / "folder/a.txt").read_text() == "folder file a"
              and (n.mnt / "folder/b.txt").read_text() == "folder file b"
              and (n.mnt / "folder/sub/c.txt").read_text() == "folder file c")
    t.ok("a deleted folder with three files comes back in full")

    # macOS programs may pass on an accented letter in another form than the pool has.
    (a.mnt / "caf\u00e9.txt").write_text("first")
    until("the accented file is shared", lambda: json.loads(a.cli("history", "caf\u00e9.txt", "--json"))["versions"])
    assert json.loads(a.cli("history", "cafe\u0301.txt", "--json"))["versions"]
    os.unlink(a.mnt / "caf\u00e9.txt")
    until("the accented file is gone", lambda: gone(a.mnt / "caf\u00e9.txt"))
    a.cli("restore", "cafe\u0301.txt")
    until("it comes back", lambda: (a.mnt / "caf\u00e9.txt").read_text() == "first")
    t.ok("history and restore find an accented name in either spelling")

    pool_wide = {f["path"] for f in json.loads(a.cli("history", "--json"))["files"]}
    assert {"gone.txt", "history.txt", "folder/a.txt", "folder/sub/c.txt"} <= pool_wide, pool_wide
    assert "changed" in a.cli("history") or "deleted" in a.cli("history")
    t.ok("history of the whole pool lists what was changed and deleted")


def past_ids(node, path):
    """Ids and times of the replaced versions a device lists for a file."""
    versions = json.loads(node.cli("history", path, "--json"))["versions"]
    return [(v["version"], v["replaced"]) for v in versions if not v.get("current")]


def restore_often(node, path, times):
    """Lengthen a file's history. A restore is a change that needs no scan."""
    for _ in range(times):
        node.cli("restore", path)


def long_history(t):
    """History has no limit on the number of versions, on any device, and survives a restart."""
    a = t.node("alice")
    (a.work / "busy.txt").write_text("the first version")
    a.create().start()
    b = t.admit(a, t.node("bob"))
    until("bob lists the file", lambda: b.cli("history", "busy.txt"))
    until("alice has shared the first version", lambda: a.status()["unindexed"] == 0)
    (a.work / "busy.txt").write_text("the second version, longer")
    until("there is a version to restore", lambda: past_ids(a, "busy.txt"))
    until("the readable copy may give way", lambda: a.run("restore", "busy.txt").returncode == 0, 90)
    # They take turns, so after an odd number the oldest version is not the current one.
    restore_often(a, "busy.txt", 41)
    expected = past_ids(a, "busy.txt")
    assert len(expected) >= 41, len(expected)
    until("bob lists all of it", lambda: past_ids(b, "busy.txt") == expected)
    t.ok(f"{len(expected)} versions of one file reach another device")
    c = t.admit(a, t.node("carol"))
    until("carol lists all of it", lambda: past_ids(c, "busy.txt") == expected)
    b.cli("restore", "busy.txt", expected[-1][0])
    until("the oldest version is back", lambda: past_ids(c, "busy.txt")[1:] == expected)
    t.ok("it reaches a new device, and its oldest version can be restored")
    longest = past_ids(c, "busy.txt")
    for n in (a, b, c):
        n.stop()
    # Alone, so that nobody can tell it again.
    c.start()
    until("carol still lists all of it", lambda: past_ids(c, "busy.txt") == longest)
    t.ok("it survives a restart")


# ---- storage members ----

def spread_storage(t):
    """Small boxes share two copies; a replacement restores the target after one dies."""
    if not knows("PUDDLE_TEST_STORAGE_WAIT_SECS"):
        raise Skip("needs a debug build for the short offline wait")
    a = t.node("alice")
    data = {f"part-{i}.bin": os.urandom(MB) for i in range(8)}
    for name, contents in data.items():
        (a.work / name).write_bytes(contents)
    a.create().start().wait_role("admin")
    until("writer publishes all eight files", lambda: a.status()["files"] == len(data))
    a.cli("set", "--availability", "unstable", "--mode", "replicate", "--replicas", "2")
    assert json.loads(a.cli("set", "--json"))["copies"] == 2
    boxes = []
    for i in range(3):
        box = t.node(f"box-{i}", flags=["--cache", "7M"])
        box.extra_env.update({"PUDDLE_TEST_STORAGE_WAIT_SECS": "2", "PUDDLE_TEST_RECENT_SECS": "2"})
        boxes.append(t.admit(a, box, "storage"))
    until("each blob has two storage copies", lambda: (c := a.status()["copies"])["short_bytes"] == 0
          and c["short_items"] == 0 and sum(b.status()["cached"] for b in boxes) >= 16 * sealed(MB), 120)
    assert all(b.status()["cached"] < 8 * sealed(MB) for b in boxes)
    t.ok("three boxes together hold two copies although none can hold the whole pool")
    boxes[0].stop(signal.SIGKILL)
    a.loses(boxes[0].name)
    replacement = t.node("replacement", flags=["--cache", "7M"])
    replacement.extra_env.update({"PUDDLE_TEST_STORAGE_WAIT_SECS": "2", "PUDDLE_TEST_RECENT_SECS": "2"})
    t.admit(a, replacement, "storage")
    until("two copies after the replacement joins", lambda: (c := a.status()["copies"])["short_bytes"] == 0
          and c["short_items"] == 0 and sum(b.status()["cached"] for b in boxes[1:] + [replacement]) >= 16 * sealed(MB), 120)
    links = {name: a.cli("share", name) for name in data}
    a.stop()
    guest = t.node("guest")
    for name, contents in data.items():
        dest = guest.dir / name
        guest.cli("get", links[name], "--to", str(dest), "--relay", "none", "--no-discovery")
        assert dest.read_bytes() == contents, name
    t.ok("every file reads byte for byte from storage with the writer offline")
    for n in boxes[1:] + [replacement]:
        n.stop()
    # A second pool with one copy. Only an order from the console makes a device a computer, so
    # this writes what that order saves.
    writer = t.node("writer")
    for name, contents in data.items():
        (writer.work / name).write_bytes(contents)
    writer.create().start().wait_role("admin")
    until("the second writer publishes", lambda: writer.status()["files"] == len(data))
    writer.cli("set", "--availability", "unstable", "--replicas", "1", "--acknowledge-risk")
    def holder(name, computer):
        node = t.node(name, flags=["--cache", "20M"])
        node.extra_env.update({"PUDDLE_TEST_RECENT_SECS": "2", "PUDDLE_TEST_WITHDRAWN_SECS": "5"})
        t.admit(writer, node, "storage")
        if computer:
            node.stop()
            (node.home / "settings.json").write_text(json.dumps({"fallback": True}))
            node.start()
        return node
    computer = holder("computer", True)
    total = len(data) * sealed(MB)
    until("with no server, the computer holds every file", lambda: computer.status()["cached"] == total, 60)
    assert computer.status()["fallback"]
    server = holder("server", False)
    # The computer has the one copy the pool wants, and the server still makes its own.
    until("the server holds every file too", lambda: server.status()["cached"] == total, 60)
    assert writer.peer("computer")["fallback"] and not writer.peer("server")["fallback"]
    t.ok("a server takes its own copy of what a computer holds")
    until("the computer lets the files go", lambda: computer.status()["cached"] == 0, 60)
    assert server.status()["cached"] == total and writer.status()["copies"]["short_bytes"] == 0
    t.ok("and the computer then gives up its own")

def mount_fails(t):
    """A Linux server whose folder cannot be mounted goes on storing copies."""
    if sys.platform != "linux":
        raise Skip("a Mac stops the pool, so that the app can say why")
    a = t.node("alice").create().start().wait_role("admin")
    server = t.node("server", flags=["--cache", "20M"], mount=True)
    # Only so that no FUSE is asked for here: what is in the way fails the mount first.
    server.extra_env["PUDDLE_TEST_NO_ATTACH"] = "1"
    server.mnt.mkdir(parents=True)
    (server.mnt / "in-the-way").write_text("")
    t.admit(a, server)
    (a.work / "file.bin").write_bytes(os.urandom(MB))
    until("the server stores the file", lambda: server.status()["cached"] >= sealed(MB))
    until("and says why there is no folder", lambda: "has no folder here" in server.log.read_text())
    until("its status says so too", lambda: "is not empty" in (server.status().get("mount_error") or ""))
    assert server.status()["mount"] is None
    assert (server.mnt / "in-the-way").exists()
    t.ok("a server that cannot mount still stores copies")

def growing_storage(t):
    """Two boxes are nearly full. A third one makes room for new files with two copies each."""
    if not knows("PUDDLE_TEST_STORAGE_WAIT_SECS"):
        raise Skip("needs a debug build for the short offline wait")
    a = t.node("alice")
    size = MB // 4
    data = {f"old-{i}.bin": os.urandom(size) for i in range(26)}
    for name, contents in data.items():
        (a.work / name).write_bytes(contents)
    a.create().start().wait_role("admin")
    until("writer publishes the first files", lambda: a.status()["files"] == len(data))
    a.cli("set", "--availability", "unstable", "--mode", "replicate", "--replicas", "2")

    def add_box(i):
        box = t.node(f"box-{i}", flags=["--cache", "7M"])
        box.extra_env.update({"PUDDLE_TEST_STORAGE_WAIT_SECS": "2", "PUDDLE_TEST_RECENT_SECS": "2"})
        return t.admit(a, box, "storage")

    def safe(files, boxes):
        c = a.status()["copies"]
        return (c["short_bytes"] == 0 and c["short_items"] == 0 and a.status()["files"] == files
                and sum(b.status()["cached"] for b in boxes) >= 2 * files * sealed(size))

    boxes = [add_box(0), add_box(1)]
    until("both boxes hold everything", lambda: safe(26, boxes), 60)
    boxes.append(add_box(2))
    for i in range(10):
        data[f"new-{i}.bin"] = os.urandom(size)
        (a.work / f"new-{i}.bin").write_bytes(data[f"new-{i}.bin"])
    until("every old and new file has two storage copies", lambda: safe(36, boxes), 90)
    assert all(b.status()["cached"] <= 7 * MB for b in boxes), [b.status()["cached"] for b in boxes]
    t.ok("a third box takes files over from two full ones, and new files get two copies")
    # Any one box can go, and what the other two hold is still the whole pool.
    links = {name: a.cli("share", name) for name in data}
    boxes[0].stop(signal.SIGKILL)
    a.stop()
    guest = t.node("guest")

    def read_back(name):
        dest = guest.dir / name
        guest.cli("get", links[name], "--to", str(dest), "--relay", "none", "--no-discovery")
        assert dest.read_bytes() == data[name], name

    # Trying the dead box first takes a few seconds for each file.
    with ThreadPoolExecutor(9) as pool:
        list(pool.map(read_back, data))
    t.ok("with one box dead and the writer offline, every file still reads back")

def storage(t):
    """A storage member copies everything but can read nothing. A newcomer joins through it alone."""
    a = t.node("alice", mount=True).create().start().wait_mounted()
    memo = b"CONFIDENTIAL MEMO CONTENT " * 8 + b"zq7-end"
    inner = b"INNER-MARKER-KX9 " * 10 + os.urandom(2 * MB)
    names = [b"quarterly-memo-zq7.txt", b"zz-secret-folder", b"inner-kx9.bin"]
    markers = [memo, inner[:1024], inner[len(inner) // 2:len(inner) // 2 + 1024], b"INNER-MARKER-KX9"]
    (a.mnt / "zz-secret-folder").mkdir()
    (a.mnt / "quarterly-memo-zq7.txt").write_bytes(memo)
    (a.mnt / "zz-secret-folder/inner-kx9.bin").write_bytes(inner)
    until("the plain files are readable to alice", lambda: (a.mnt / "zz-secret-folder/inner-kx9.bin").stat().st_size == len(inner))
    # Positive control: while alice's readable copies exist, the search must find them.
    assert leaks(a.work, markers), "the search cannot see plain contents at all"
    total = sealed(len(memo)) + sealed(len(inner))

    box = t.node("box", flags=[])
    box.join(a.invite("storage")).start().wait_role("storage")
    until("the storage member holds everything", lambda: box.status()["cached"] >= total, 60)
    assert box.status()["files"] == 2
    for node, other in ((a, box), (box, a)):
        node.hears(other.name)
        until("direct connection to " + other.name, lambda: node.peer(other.name).get("connection") == "direct")
        local = node.status()["puddle"]
        assert local["version"] and not local["older"]
        assert node.peer(other.name)["puddle"] == local
        members = json.loads(node.cli("--pool", POOL, "members", "--json"))
        assert {m["name"] for m in members if m.get("connection") == "direct"} == {other.name}
        assert {m["name"] for m in members if m["puddle"] == local} == {node.name, other.name}
    found = leaks(box.home, names + markers)
    assert not found, f"plain data on the storage member: {found}"
    t.ok(f"storage member holds {total / MB:.1f} MB of encrypted copies; no name or plain content is on its disk")
    until("storage verifies both encrypted copies", lambda: json.loads(box.cli("verify", "--json"))["verified"] == 2)
    assert "2 verified" in a.cli("verify")
    box.refusal("snapshot", "x", contains="only stores encrypted data")
    box.refusal("keep", ".", contains="only stores encrypted data")
    box.refusal("history", contains="only stores encrypted data")
    t.ok("storage member refuses to list history or make snapshots")

    ticket = a.invite("editor")
    time.sleep(5 * SLOW)  # the invite is only known to alice until its change reaches the storage member
    a.stop()
    carol = t.node("carol", mount=True)
    carol.join(ticket).start()
    until("carol is let in but has no key yet", lambda: "hand over the pool's key" in (carol.status() or {}).get("waiting", ""), 60)
    assert carol.status()["role"] == "editor"
    t.ok("with the author stopped, a newcomer is let in by the storage member but waits for a key")

    a.start().wait_mounted()
    carol.wait_mounted()
    until("carol reads the memo", lambda: (carol.mnt / "quarterly-memo-zq7.txt").read_bytes() == memo)
    assert (carol.mnt / "zz-secret-folder/inner-kx9.bin").read_bytes() == inner
    until("carol holds both files", lambda: carol.status()["cached"] >= total, 60)
    t.ok("the author comes back, hands the key over, and the newcomer reads everything")

    a.stop()
    assert (carol.mnt / "quarterly-memo-zq7.txt").read_bytes() == memo
    assert (carol.mnt / "zz-secret-folder/inner-kx9.bin").read_bytes() == inner
    assert box.status()["cached"] >= total
    t.ok("with the author offline again, the newcomer still reads every file from its own copies and the storage member's")

    # Flip a byte without changing the length or the store's record of completeness.
    blob = next(f for f in (box.home / "blobs/data").glob("*.data") if f.stat().st_size == sealed(len(inner)))
    damaged = blob.read_bytes()
    damaged = bytes([damaged[0] ^ 1]) + damaged[1:]
    blob.write_bytes(damaged)
    result = box.run("verify", "--json")
    report = json.loads(result.stdout)
    assert result.returncode and not report["ok"] and report["verified"] == report["corrupt"] == 1, report
    assert report["issues"] == [{"hash": blob.stem, "status": "corrupt"}]
    assert blob.read_bytes() == damaged
    t.ok("verification detects a damaged storage copy and leaves it alone")


def open_files(t):
    """A file that is written to all the time is shared anyway, without filling the history."""
    if not knows("PUDDLE_TEST_BUSY_SECS"):
        raise Skip("needs a debug build, or it would take five minutes for each version")
    a, b, guest = t.node("alice"), t.node("bob", flags=[]), t.node("guest")
    a.extra_env = {"PUDDLE_TEST_BUSY_SECS": "3"}
    a.create().start()
    t.admit(a, b)
    log = a.work / "recording.raw"
    log.write_bytes(b"before")
    versions = lambda n: json.loads(n.cli("history", "recording.raw", "--json"))["versions"]
    until("bob has the first version", lambda: [v["size"] for v in versions(b)] == [6])

    def link():
        r = b.run("share", "recording.raw")
        # Only this answer is asked again: a version arrived that bob had not seen.
        assert r.returncode == 0 or "just changed. Look at it" in r.stderr, r.stderr
        return r.returncode == 0 and r.stdout.strip()

    def read(name):
        out = guest.dir / name
        guest.cli("get", until("bob can share what he sees", link), "--to", str(out), "--relay", "none", "--no-discovery")
        return out.read_bytes()

    content, sizes, done = bytearray(b"before"), [], threading.Event()

    def write():
        with open(log, "ab", buffering=0) as f:
            while not done.wait(0.2):
                piece = os.urandom(64 << 10)
                content.extend(piece)
                f.write(piece)

    def grown():
        size = next(v["size"] for v in versions(b) if v.get("current"))
        if size != 6 and size not in sizes:
            sizes.append(size)
        return len(sizes) >= 4

    writer = threading.Thread(target=write)
    writer.start()
    try:
        until("bob sees it grow", grown, 90)
        part = read("part")
        assert len(part) > 6 and bytes(content).startswith(part), "bob has something that was never in the file"
        # puddle may be killed at any moment of this.
        a.stop(signal.SIGKILL)
        a.start()
        size = max(sizes)
        until("it goes on after a restart", lambda: grown() and max(sizes) > size, 90)
    finally:
        done.set()
        writer.join()
    t.ok("bob gets a file that never stops changing, also after alice was killed")

    until("bob has all of it", lambda: next(v["size"] for v in versions(b) if v.get("current")) == len(content), 60)
    assert read("whole") == bytes(content)
    for n in (a, b):
        past = [v["size"] for v in versions(n) if not v.get("current")]
        # The kill can leave one part behind.
        assert 6 in past and len(past) <= 2, past
    t.ok("the finished file arrives, and the parts are not in its history")

    size = sealed(len(content))
    for n in (a, b):
        until(f"{n.name} removes the parts", lambda: sum(f.stat().st_size for f in (n.home / "blobs/data").glob("*.data")) < 2 * size, 240)
    t.ok("the parts do not stay on disk")


def dot_names(t):
    """Files with dot names are shared like any other, except what a system makes for itself."""
    a, b = t.node("alice"), t.node("bob", flags=[])
    # As an older puddle leaves them: on disk, and in no index.
    (a.work / "code/.git/refs/tags").mkdir(parents=True)
    for name in ("code/main.c", "code/.git/HEAD", "code/.env", "code/.DS_Store", "code/._main.c", ".Trash-1000/x"):
        (a.work / name).parent.mkdir(exist_ok=True)
        (a.work / name).write_text(name)
    (b.work / "code").mkdir(parents=True)
    (b.work / "code/.env").write_text("bob had another one")
    t.admit(a.create().start(), b)
    paths = lambda n: {f["path"] for f in json.loads(n.cli("history", "--json"))["files"]}
    until("both have all versions", lambda: all(n.status()["files"] == 4 and n.status()["unindexed"] == 0 for n in (a, b)), 60)
    until("bob holds them", lambda: a.status()["only_here"] == 0, 60)
    sizes = lambda n, path: [v["size"] for v in json.loads(n.cli("history", path, "--json"))["versions"]]
    for n in (a, b):
        assert sizes(n, "code/.git/HEAD") == [len("code/.git/HEAD")]
        assert sorted(sizes(n, "code/.env")) == [len("code/.env"), len("bob had another one")], sizes(n, "code/.env")
    a.refusal("info", "code/.DS_Store", contains="system file")
    a.refusal("share", "code/.env", contains="starts with a dot")
    t.ok("dotfiles that were only on one device are shared, and different ones are both kept")
    b.stop()
    out = subprocess.run([BIN, "--home", str(b.home), "leave", "--force"], capture_output=True, text=True, env=b.env(), timeout=60)
    assert out.returncode == 0, out.stderr
    left = next(p.parent for p in b.dir.rglob("tags") if p.is_dir() and p.parent.name == "refs")
    assert (left.parent / "HEAD").read_text() == "code/.git/HEAD"
    t.ok("an empty folder in .git arrives too")


def repairing(t):
    """A damaged copy is replaced by a good one from another device, and never thrown away before."""
    a, box = t.node("alice"), t.node("box", flags=[])
    data = os.urandom(3 * MB + 5)
    (a.work / "photo.raw").write_bytes(data)
    a.create().start()
    box.join(a.invite("storage")).start().wait_role("storage")
    until("both have a copy", lambda: all(json.loads(n.cli("verify", "--json"))["verified"] == 1 for n in (a, box)), 60)
    paths = {n: next(f for f in (n.home / "blobs/data").glob("*.data") if f.stat().st_size == sealed(len(data))) for n in (a, box)}
    good = paths[box].read_bytes()

    def damage(n, at):
        with open(paths[n], "r+b") as f:
            f.seek(at)
            f.write(bytes([good[at] ^ 1]))
        return paths[n].read_bytes()

    damage(box, 2 * MB)
    assert json.loads(box.run("verify", "--json").stdout)["corrupt"] == 1
    until("the status says so", lambda: box.status()["damaged"] == 1 and "damaged" in box.cli("status"))
    until("nobody is told that the damaged copy is complete", lambda: a.peer("box")["files"] == 0)
    report = json.loads(box.cli("verify", "--repair", "--json"))
    assert report["ok"] and report["repaired"] == report["verified"] == 1, report
    assert paths[box].read_bytes() == good
    until("the status is clean", lambda: box.status()["damaged"] == 0)
    until("the copy counts again", lambda: a.peer("box")["files"] == 1)
    t.ok("a damaged copy is not counted, and repaired from another device")

    paths[box].unlink()
    assert json.loads(box.run("verify", "--json").stdout)["ok"] is False
    assert json.loads(box.cli("verify", "--repair", "--json"))["repaired"] == 1
    assert paths[box].read_bytes() == good
    t.ok("a missing file is brought back")

    if (a.work / "photo.raw").exists():
        damage(a, 5), damage(box, MB)
        for n in (a, box):
            n.run("verify", "--json")
        until("alice makes a good copy from the readable one", lambda: paths[a].read_bytes() == good, 30)
        until("it counts", lambda: a.status()["damaged"] == 0 and box.peer("alice")["files"] == 1, 30)
        assert json.loads(box.cli("verify", "--repair", "--json"))["repaired"] == 1
        t.ok("the readable copy of a file replaces a damaged encrypted one")
        # Puddle removes the readable copy when it stops.
        until("the copy counts again", lambda: a.peer("box")["files"] == 1)
        a.stop()
        a.start()
        assert not (a.work / "photo.raw").exists()
        until("they see each other", lambda: a.peer("box")["files"] == box.peer("alice")["files"] == 1, 30)

    damaged = {n: damage(n, at) for n, at in ((a, 5), (box, MB))}
    for n in (a, box):
        assert json.loads(n.run("verify", "--json").stdout)["corrupt"] == 1
    until("both know", lambda: a.peer("box")["files"] == box.peer("alice")["files"] == 0)
    for n in (a, box):
        assert n.run("verify", "--repair").returncode, "there was no good copy to repair it from"
        assert paths[n].read_bytes() == damaged[n], "a damaged copy was changed without a good one"
    t.ok("without a good copy, the damaged ones stay as they are")
    if not knows("PUDDLE_TEST_CHECK_SOON"):
        return  # it would take a month

    box.stop()
    paths[box].write_bytes(good)
    box.start()
    until("alice sees the good copy", lambda: a.peer("box")["files"] == 1)
    a.stop()
    a.extra_env = {"PUDDLE_TEST_CHECK_SOON": "1"}
    a.start()
    until("alice repairs hers by herself", lambda: paths[a].read_bytes() == good, 60)
    t.ok("puddle finds and repairs damage without being asked")


def file_info(t):
    """`puddle info` says whether a stable device has the exact version of a file that is shown."""
    a = t.node("alice", flags=[], mount=True).create().start().wait_mounted()
    a.cli("set", "--availability", "unstable")
    until("alice is unstable", lambda: a.status()["availability"] == "unstable")

    def info(path):
        return json.loads(a.cli("info", str(path), "--json"))

    (a.mnt / "docs").mkdir()
    (a.mnt / "docs/one.txt").write_text("first version")
    assert info("docs/one.txt")["state"] == "saving"
    until("it is saved", lambda: info("docs/one.txt")["state"] == "missing")
    assert "no stable device" in info("docs/one.txt")["detail"]
    t.ok("without a storage device, a file is saving and then not stored")

    box = t.node("box", flags=[])
    box.join(a.invite("storage")).start().wait_role("storage")
    until("one copy is short of two", lambda: info(a.mnt / "docs/one.txt")["state"] == "short", 60)
    assert info("docs")["stored"] == 0
    a.cli("set", "--replicas", "1", "--acknowledge-risk")
    until("box reports the file", lambda: info(a.mnt / "docs/one.txt")["state"] == "stored", 60)
    i = info(a.mnt / "docs/one.txt")
    assert i["path"] == "docs/one.txt" and i["pool"] == POOL, i
    assert {d["name"]: d["holds"] for d in i["devices"]} == {"alice": "full", "box": "full"}, i
    assert info("docs")["stored"] == info(a.mnt)["files"] == 1
    t.ok("a full path works, and the storage device is listed with a full copy")

    box.stop()
    a.loses("box")
    i = info("docs/one.txt")
    assert i["state"] == "stored" and "offline" in i["detail"], i
    (a.mnt / "docs/one.txt").write_text("the second version")
    seen = set()
    until("the edit is saved", lambda: seen.add(info("docs/one.txt")["state"]) or "missing" in seen)
    assert "stored" not in seen, "the older version on the storage device was taken for the new one"
    i = info("docs")
    assert (i["stored"], i["files"], i["pending"]) == (0, 1, ["docs/one.txt"]), i
    assert [v["size"] for v in info("docs/one.txt")["versions"]] == [18, 13]
    t.ok("an edit made while the storage device is away does not count as stored")

    box.start()
    until("box has the edit", lambda: info("docs/one.txt")["state"] == "stored", 60)
    assert "On a stable device" in a.cli("info", "docs/one.txt")
    a.refusal("info", "nothing.txt", contains="there is no file")
    a.refusal("info", "/etc/hosts", contains="not in a pool")
    t.ok("it is stored again once the storage device is back")


def links(t):
    """Somebody outside the pool downloads the file a link is for, and nothing else."""
    a = t.node("alice", mount=True).create().start().wait_mounted()
    box = t.node("box", flags=[])
    box.join(a.invite("storage")).start().wait_role("storage")
    big, other = os.urandom(3 * MB + 17), os.urandom(2 * MB + 5)
    (a.mnt / "docs").mkdir()
    (a.mnt / "docs/plan.txt").write_text("the first plan")
    (a.mnt / "big.bin").write_bytes(big)
    (a.mnt / "other.bin").write_bytes(other)
    (a.mnt / "empty.txt").touch()
    until("box has every file", lambda: (i := json.loads(a.cli("info", "", "--json")))["files"] == i["stored"] == 4, 60)

    guest = t.node("guest")

    def get(link, name):
        guest.cli("get", link, "--to", str(guest.dir / name), "--relay", "none", "--no-discovery")
        return (guest.dir / name).read_bytes()

    def refused(link, contains):
        guest.refusal("get", link, "--to", str(guest.dir / "never"), "--relay", "none", "--no-discovery", contains=contains)
        assert gone(guest.dir / "never") and not list(guest.dir.glob(".puddle-*")), "a refused download left a file behind"

    plan, whole, empty = (a.cli("share", p) for p in (str(a.mnt / "docs/plan.txt"), "big.bin", "empty.txt"))
    assert get(plan, "plan") == b"the first plan" and get(whole, "big") == big and get(empty, "empty") == b""
    into = guest.dir / "into"
    into.mkdir()
    guest.cli("get", plan, "--to", str(into), "--relay", "none", "--no-discovery")
    assert listing(into) == {"plan.txt"}
    guest.refusal("get", plan, "--to", str(into), "--relay", "none", "--no-discovery", contains="already exists")
    assert guest.status() is None and not (guest.home / "config.json").exists()
    t.ok("a device in no pool downloads a small, a large and an empty file, and replaces nothing")

    # The encrypted copies are named by their hash. A link changed to name another one has no valid signature.
    hashes = {f.stat().st_size: bytes.fromhex(f.stem) for f in (a.home / "blobs/data").glob("*.data")}
    raw = base64.urlsafe_b64decode((body := whole.removeprefix("puddle://share/")) + "=" * (-len(body) % 4))
    shared, unshared = hashes[sealed(len(big))], hashes[sealed(len(other))]
    assert raw.count(shared) == 1
    forged = base64.urlsafe_b64encode(raw.replace(shared, unshared)).decode().rstrip("=")
    refused("puddle://share/" + forged, "not valid")
    t.ok("a link changed to ask for another file is refused")

    a.refusal("share", "docs", contains="is a folder")
    a.refusal("share", "nothing.txt", contains="there is no file")
    a.refusal("share", "big.bin", "--days", "31", contains="1–30 days")
    r = t.admit(a, t.node("reader"), "reader")
    r.refusal("share", "big.bin", contains="only admins and editors")
    box.refusal("share", "big.bin", contains="only stores encrypted data")
    b = t.admit(a, t.node("bob"))
    until("bob sees the file", lambda: json.loads(b.cli("info", "big.bin", "--json"))["state"] == "stored")
    bobs = b.cli("share", "big.bin")
    until("the others have heard of bob", lambda: get(bobs, f"bobs-{time.time()}") == big)
    a.cli("remove", "bob")
    b.stop()
    tries = (guest.dir / f"bob-{n}" for n in range(1000))
    until("the others hear that bob is gone", lambda: guest.run(
        "get", bobs, "--to", str(next(tries)), "--relay", "none", "--no-discovery").returncode)
    refused(bobs, "not valid")
    t.ok("readers and storage devices cannot share, and a removed device's link stops working")

    (a.mnt / "docs/plan.txt").write_text("a second, secret plan")
    until("the edit is stored", lambda: json.loads(a.cli("info", "docs/plan.txt", "--json"))["state"] == "stored", 60)
    ids = {l["path"]: l["id"] for l in json.loads(a.cli("share", "--json"))}
    assert set(ids) == {"docs/plan.txt", "big.bin", "empty.txt"}, ids
    a.cli("share", "--cancel", ids["big.bin"])
    a.refusal("share", "--cancel", ids["big.bin"], contains="no link")
    a.settled()  # box learns of it with alice's next announcement
    refused(whole, "was cancelled")
    a.stop()
    assert get(plan, "plan-again") == b"the first plan"
    refused(whole, "was cancelled")
    t.ok("with its author offline, the storage device serves the version that was shared and refuses the cancelled link")

    a.start().wait_mounted().hears("box")
    a.settled()
    refused(whole, "was cancelled")
    assert "big.bin" not in a.cli("share")
    t.ok("a cancelled link stays cancelled after a restart")


# ---- invites ----

def shell_cd(a):
    # A mock mount path keeps this check independent of FUSE and FSKit.
    if os.path.lexists("/puddle"):
        return
    script = a.cli("shell")
    assert "__PUDDLE_COMMAND__" not in script
    assert "PUDDLE_CD_ENROLL" not in script and "--enroll" not in script
    helper = a.dir / "cd.sh"
    exe = "'" + str(pathlib.Path(a.binary).resolve()) + "'"
    assert exe in script
    helper.write_text(script.replace(exe, "mock_puddle"))
    (a.dir / "pool with spaces/sub folder").mkdir(parents=True)
    for shell in ("bash", "zsh"):
        if not shutil.which(shell):
            continue
        check = r"""
            set -eu
            mock_puddle() {
                [[ $1 == --home && $2 == "$TEST_HOME" ]] || return 41
                shift 2
                case "$*" in
                    'path -- family'|'path -- kmbr.io')
                        printf '%s\n' "$HOME/pool with spaces" ;;
                    *) return 42 ;;
                esac
            }
            source ./cd.sh
            cd "/puddle/family/sub folder"
            [[ $PWD == "$HOME/pool with spaces/sub folder" ]]
            cd /puddle/kmbr.io/
            [[ $PWD == "$HOME/pool with spaces" ]]
            if cd /puddle/missing; then exit 2; fi
            if PUDDLE_CD_ENROLL=1 cd /puddle/missing; then exit 2; fi
            if cd /puddle/family/..; then exit 3; fi
            [[ $PWD == "$HOME/pool with spaces" ]]
            cd ..
            cd -
            [[ $PWD == "$HOME/pool with spaces" ]]
            cd
            [[ $PWD == "$HOME" ]]
            if source ./cd.sh; then exit 4; fi
        """
        args = ["-f"] if shell == "zsh" else ["--norc"]
        r = subprocess.run([shell, *args, "-c", check], cwd=a.dir, env={**a.env(), "TEST_HOME": str(a.home)},
                           capture_output=True, text=True, timeout=10)
        assert r.returncode == 0, (shell, r.returncode, r.stderr)


def enrollment(t):
    """A returning user gets a fresh device and keys under the issuing admin's policy."""
    a, b, c = t.node("alice"), t.node("second"), t.node("third")
    shell_cd(a)
    assert json.loads(a.cli("identity", "status", "--json")) is None
    user = json.loads(a.cli("identity", "create", "--json", "--", "Chris"))["id"]
    assert json.loads(a.cli("identity", "status", "--json")) == {"name": "Chris", "id": user}
    # Native Keychain import uses a binary pipe and returns only public fields.
    other = t.node("keychain")
    def record(data, *args):
        return subprocess.run([BIN, "--home", str(other.home), "identity", "keychain-record", "--json", *args],
                              env=other.env(), input=data, capture_output=True, timeout=10)
    raw = (a.home / "identity.bin").read_bytes()
    inspected = record(raw)
    assert json.loads(inspected.stdout) == {"name": "Chris", "id": user} and not inspected.stderr
    mismatch = json.loads(t.node("different").cli("identity", "create", "Chris", "--json"))["id"]
    for data, expected in [(raw, mismatch), (raw[:-1], user), (raw + bytes(200), user)]:
        refused = record(data, "--install", expected)
        assert refused.returncode and not refused.stdout and raw[4:36] not in refused.stderr
    assert not (other.home / "identity.bin").exists()
    assert json.loads(record(raw, "--install", user).stdout)["id"] == user
    assert record(raw, "--install", user).returncode
    assert (other.home / "identity.bin").read_bytes() == raw
    backup = a.dir / "personal-backup"
    a.cli("identity", "backup", str(backup))
    for n in (b, c):
        n.cli("identity", "recover", input=backup.read_text())
    # Enrollment takes a public address, never a domain name.
    b.refusal("enroll", "docs.example.org", "--relay", "none", "--no-discovery", contains="puddle address")
    b.refusal("enroll", "kmbr.io", "--request", "--relay", "none", "--no-discovery", contains="puddle address")
    b.refusal("path", POOL, contains="no local pool")
    t.ok("enroll refuses domain names and path requires a local pool")
    (a.work / "first").write_text("the original")
    a.create().start().wait_role("admin")
    def enrolled(n):
        rows = json.loads(n.cli("enrollment", "devices", "--json"))
        for row in rows:
            for field in ("admin", "device", "user"):
                assert re.fullmatch("[0-9a-f]{64}", row[field]), row
        return rows

    def users(n):
        rows = json.loads(n.cli("users", "list", "--json"))
        for row in rows:
            assert set(row) == {"id", "name", "role", "devices", "issuers"}, row
            assert re.fullmatch("[0-9a-f]{64}", row["id"]), row
            assert row["name"] is None or isinstance(row["name"], str), row
            assert row["role"] is None or row["role"] in ("reader", "editor", "admin"), row
            assert type(row["devices"]) is int and type(row["issuers"]) is int, row
        by_id = {row["id"]: row for row in rows}
        assert len(by_id) == len(rows), rows
        return by_id

    assert enrolled(a) == []
    assert users(a) == {}
    assert a.cli("enrollment", "devices") == ""
    invited = t.admit(a, t.node("invited"), "reader")
    assert enrolled(a) == []
    invited.refusal("enrollment", "devices", "--json", contains="only an admin")
    for cmd in (["list", "--json"], ["name", user, "--name=Nope"], ["unname", user],
                ["role", user, "--role", "reader"], ["disable", user]):
        invited.refusal("users", *cmd, contains="only an admin")
    a.refusal("path", POOL, contains="not mounted")
    address = a.cli("address")
    args = ["enroll", address, "--name", "second", "--relay", "none", "--no-discovery"]
    b.refusal(*args, contains="not enabled")
    long_label = "é" * 32
    a.refusal("users", "name", user, f"--name={long_label}x", contains="64")
    a.cli("users", "name", user, f"--name={long_label}")
    assert users(a) == {user: {"id": user, "name": long_label, "role": None, "devices": 0, "issuers": 0}}
    assert long_label.encode() not in (a.home / "members.bin").read_bytes()
    b.refusal(*args, contains="not enabled")
    a.cli("users", "name", user, "--name=Chris (ops)")
    assert users(a) == {user: {"id": user, "name": "Chris (ops)", "role": None, "devices": 0, "issuers": 0}}
    assert b"Chris (ops)" not in (a.home / "members.bin").read_bytes()
    b.refusal(*args, contains="not enabled")
    a.cli("users", "unname", user)
    assert users(a) == {}
    a.refusal("users", "unname", user, contains="no name")
    a.refusal("users", "role", user, "--role", "storage", contains="storage")
    a.refusal("enrollment", "allow", user, "--role", "storage", contains="storage")
    a.cli("enrollment", "allow", user, "--role", "editor")
    assert json.loads(a.cli("enrollment", "list", "--json")) == [{"id": user, "role": "editor"}]
    assert enrolled(a) == []
    stranger = t.node("stranger")
    other_user = json.loads(stranger.cli("identity", "create", "Chris", "--json"))["id"]
    stranger.refusal(*args, "--identity-id", user, contains="identity changed")
    stranger.refusal(*args, contains="not enabled")
    assert not (stranger.home / "config.json").exists()
    assert enrolled(a) == []
    t.ok("same name with a different key is refused")
    guard = a.home / "enrollments-v2.bin"
    guard.rename(a.dir / "saved-guard")
    assert not json.loads(a.cli("enrollment", "list", "--json"))
    assert users(a) == {user: {"id": user, "name": None, "role": None, "devices": 0, "issuers": 1}}
    b.refusal(*args, contains="disabled")
    (a.dir / "saved-guard").rename(guard)
    assert users(a) == {user: {"id": user, "name": None, "role": "editor", "devices": 0, "issuers": 1}}
    b.cli("enroll", "--identity-id", user, "--name", "second", "--relay", "none", "--no-discovery",
          "--", "-", input=address + "\n")
    assert not (b.home / "pending-enrollment.json").exists()
    # Model losing the reply after the admin accepted it. The pending device
    # keys must be reused, even if enrollment is now disabled.
    cfg = b.home / "config.json"
    original = json.loads(cfg.read_text())
    pending = b.home / "pending-enrollment.json"
    cfg.rename(pending)
    pending.write_text(json.dumps([user, original]))
    device = b.cli("enrollment", "pending").split()[-1]
    admin = enrolled(a)[0]["admin"]
    assert admin.startswith(a.status()["id"])
    second_row = {"user": user, "device": device, "name": "second", "role": "editor", "admin": admin}
    assert enrolled(a) == [second_row]
    text = a.cli("enrollment", "devices")
    assert all(part in text for part in (user, device, "editor", "second", admin)), text
    b.refusal("enrollment", "cancel", user, contains="does not match")
    b.refusal("create", POOL, contains="pending")
    assert pending.exists()
    a.cli("enrollment", "disable", user)
    assert enrolled(a) == [second_row]
    b.cli(*args)
    assert json.loads(cfg.read_text())["node_key"] == original["node_key"]
    assert not pending.exists()
    assert enrolled(a) == [second_row]
    t.ok("retry after a lost reply recovers the same device")
    b.start().wait_role("editor").hears("alice")
    b.refusal("enrollment", "allow", user, "--role", "admin", contains="only an admin")
    b.refusal("enrollment", "devices", contains="only an admin")
    b.refusal("enrollment", "devices", "--json", contains="only an admin")
    for cmd in (["list", "--json"], ["name", user, "--name=Nope"], ["unname", user],
                ["role", user, "--role", "reader"], ["disable", user]):
        b.refusal("users", *cmd, contains="only an admin")
    until("second has the index", lambda: b.status()["files"] == 1)
    assert not json.loads(a.cli("enrollment", "list", "--json"))
    c.refusal(*args, contains="not enabled")
    (b.work / "second").write_text("an edit")
    until("first sees the edit", lambda: a.status()["files"] == 2)
    t.ok("disabling enrollment leaves the existing device working")
    a.cli("enrollment", "allow", user, "--role", "reader")
    d = t.node("fourth")
    d.cli("identity", "recover", input=backup.read_text())
    d.cli("enroll", address, "--name", "fourth", "--relay", "none", "--no-discovery")
    fourth = next(m["device"] for m in enrolled(a) if m["name"] == "fourth")
    assert fourth.startswith(next(m["id"] for m in json.loads(a.cli("members", "--json")) if m["name"] == "fourth"))
    a.cli("enrollment", "allow", other_user, "--role", "admin")
    stranger.cli("enroll", address, "--name", "stranger", "--relay", "none", "--no-discovery")
    stranger.start().wait_role("admin").hears("alice")
    other_device = next(m["device"] for m in enrolled(a) if m["name"] == "stranger")
    assert other_device.startswith(stranger.status()["id"])
    fourth_row = {"user": user, "device": fourth, "name": "fourth", "role": "reader", "admin": admin}
    stranger_row = {"user": other_user, "device": other_device, "name": "stranger", "role": "admin", "admin": admin}
    expected = sorted([second_row, fourth_row, stranger_row], key=lambda r: (r["user"], r["device"]))
    assert enrolled(a) == expected
    until("second admin sees enrolled devices", lambda: enrolled(stranger) == expected)
    a.cli("users", "name", user, "--name=Shared Label")
    a.cli("users", "name", other_user, "--name=Shared Label")
    assert b"Shared Label" not in (a.home / "members.bin").read_bytes()
    assert users(a) == {
        user: {"id": user, "name": "Shared Label", "role": "reader", "devices": 2, "issuers": 1},
        other_user: {"id": other_user, "name": "Shared Label", "role": "admin", "devices": 1, "issuers": 1},
    }
    until("second admin sees user names", lambda: users(stranger) == {
        user: {"id": user, "name": "Shared Label", "role": None, "devices": 2, "issuers": 1},
        other_user: {"id": other_user, "name": "Shared Label", "role": None, "devices": 1, "issuers": 1},
    })
    assert b"Shared Label" not in (stranger.home / "members.bin").read_bytes()
    stranger.cli("users", "role", user, "--role", "editor")
    until("alice sees both issuers", lambda: users(a)[user] == {
        "id": user, "name": "Shared Label", "role": "reader", "devices": 2, "issuers": 2,
    })
    assert users(stranger)[user] == {
        "id": user, "name": "Shared Label", "role": "editor", "devices": 2, "issuers": 2,
    }
    a.cli("users", "role", user, "--role", "admin")
    assert users(a)[user] == {"id": user, "name": "Shared Label", "role": "admin", "devices": 2, "issuers": 2}
    assert enrolled(a) == expected and users(stranger)[user]["role"] == "editor"
    a.cli("enrollment", "disable", other_user)
    assert enrolled(a) == expected
    assert users(a)[other_user] == {"id": other_user, "name": "Shared Label", "role": None, "devices": 1, "issuers": 0}
    unrelated = t.admit(a, t.node("unrelated"), "reader")
    a.cli("remove", "second")
    a.cli("remove", "unrelated")
    remaining = [r for r in expected if r["device"] != device]
    assert enrolled(a) == remaining
    until("second admin drops removed device", lambda: enrolled(stranger) == remaining)
    until("both admins renew enabled permissions after unrelated removal", lambda: (
        users(a) == {
            user: {"id": user, "name": "Shared Label", "role": "admin", "devices": 1, "issuers": 2},
            other_user: {"id": other_user, "name": "Shared Label", "role": None, "devices": 1, "issuers": 0},
        }
        and users(stranger) == {
            user: {"id": user, "name": "Shared Label", "role": "editor", "devices": 1, "issuers": 2},
            other_user: {"id": other_user, "name": "Shared Label", "role": None, "devices": 1, "issuers": 0},
        }
    ))
    fifth = t.node("fifth")
    fifth.cli("identity", "recover", input=backup.read_text())
    fifth.cli("enroll", address, "--name", "fifth", "--relay", "none", "--no-discovery")
    assert next(r for r in enrolled(a) if r["name"] == "fifth")["role"] == "admin"
    t.ok("enabled permissions renew automatically after unrelated removal while disabled ones stay disabled")
    invited.refusal("enrollment", "revoke", user, contains="only an admin")
    stranger.refusal("enrollment", "revoke", other_user, contains="itself")
    assert "Removed 2" in a.cli("enrollment", "revoke", user)
    assert enrolled(a) == [stranger_row]
    until("both admins see the revocation and drop permissions", lambda: (
        enrolled(stranger) == [stranger_row]
        and users(a)[user]["role"] is None and users(a)[user]["issuers"] == 0
        and users(stranger)[user]["role"] is None and users(stranger)[user]["issuers"] == 0
    ))
    assert "invited" in [m["name"] for m in json.loads(a.cli("members", "--json"))]
    a.refusal("enrollment", "revoke", user, contains="no active permission")
    c.refusal(*args, contains="not enabled")
    c.refusal("enroll", stranger.cli("address"), "--name", "third", "--relay", "none", "--no-discovery",
              contains="not enabled")
    t.ok("revocation removes all linked devices, stops renewal across admins, and preserves unrelated members")
    abandoned = c.home / "pending-enrollment.json"
    abandoned.write_text(json.dumps([user, original]))
    c.cli("enrollment", "cancel", device)
    assert not abandoned.exists() and json.loads(c.cli("identity", "--json"))["id"] == user
    t.ok("discarding a pending enrollment needs its device ID and preserves the personal identity")

    stranger.cli("users", "role", user, "--role", "reader")
    a.cli("users", "role", user, "--role", "reader")
    a.cli("users", "role", user, "--role", "editor")
    until("both admins see two issuers",
          lambda: users(a)[user]["issuers"] == 2 and users(stranger)[user]["issuers"] == 2)
    stranger.cli("users", "disable", user)
    assert users(stranger)[user] == {"id": user, "name": "Shared Label", "role": None, "devices": 0, "issuers": 1}
    until("alice sees selective disable", lambda: users(a)[user] == {
        "id": user, "name": "Shared Label", "role": "editor", "devices": 0, "issuers": 1,
    })
    c.refusal("enroll", stranger.cli("address"), "--name", "third", "--relay", "none", "--no-discovery",
              contains="not enabled")
    c.cli("enroll", address, "--name", "third", "--relay", "none", "--no-discovery")
    assert next(r for r in enrolled(a) if r["name"] == "third")["role"] == "editor"
    a.cli("users", "role", user, "--role", "reader")
    assert next(r for r in enrolled(a) if r["name"] == "third")["role"] == "editor"
    stranger.cli("users", "name", other_user, "--name=Sam (admin)")
    until("alice sees renamed user after rotation", lambda: users(a)[other_user] == {
        "id": other_user, "name": "Sam (admin)", "role": None, "devices": 1, "issuers": 0,
    })
    assert b"Sam (admin)" not in (a.home / "members.bin").read_bytes()
    a.cli("users", "unname", user)
    assert users(a)[user] == {"id": user, "name": None, "role": "reader", "devices": 1, "issuers": 1}
    until("second admin sees cleared user name", lambda: users(stranger)[user] == {
        "id": user, "name": None, "role": None, "devices": 1, "issuers": 1,
    })
    t.ok("users list, labels, roles and selective disable sync across admins and survive rotation")

    # Changing the existing devices' access requires a fresh enrollment.
    a.refusal("users", "role", user, "--role", "storage", "--reset-devices", contains="storage")
    assert users(a)[user]["devices"] == 1
    a.cli("users", "role", user, "--role", "reader", "--reset-devices")
    assert users(a)[user] == {"id": user, "name": None, "role": "reader", "devices": 0, "issuers": 1}
    replacement = t.node("replacement")
    replacement.cli("identity", "recover", input=backup.read_text())
    replacement.cli("enroll", address, "--name", "replacement", "--relay", "none", "--no-discovery")
    replacement.start().wait_role("reader").hears("alice")
    assert [(r["name"], r["role"]) for r in enrolled(a) if r["user"] == user] == [("replacement", "reader")]
    t.ok("reset removes the editor before allowing a fresh reader device")

    # Two admins operate apart. Only the issuer sees the new device before revocation.
    owner = t.node("owner").create().start().wait_role("admin")
    issuer = t.admit(owner, t.node("issuer"), "admin")
    late = t.node("late")
    person = json.loads(late.cli("identity", "create", "Late", "--json"))["id"]
    for admin_node in (owner, issuer):
        admin_node.cli("enrollment", "allow", person, "--role", "reader")
    owner.stop()
    late.cli("enroll", issuer.cli("address"), "--name", "late", "--relay", "none", "--no-discovery")
    assert len(enrolled(issuer)) == 1
    issuer.stop()
    owner.start().wait_role("admin")
    assert "Removed 0" in owner.cli("enrollment", "revoke", person)

    # Both endpoints changed on restart. Seed just the owner's new address
    # from an unused invite so they can meet without discovery or a relay.
    bridge = t.node("bridge").join(owner.invite("reader"))
    config = issuer.home / "config.json"
    data = json.loads(config.read_text())
    data["peers"] = json.loads((bridge.home / "config.json").read_text())["peers"]
    config.write_text(json.dumps(data))
    issuer.start().wait_role("admin").hears("owner")
    until("late enrollment removed on both admins",
          lambda: all(not enrolled(n) and not n.peer("late") for n in (owner, issuer)), 45)
    t.ok("revocation catches a device enrolled by a disconnected admin")


def enrollment_approval(t):
    """A device requests approval from an admin without automatic enrollment permission."""
    a = t.node("alice")
    (a.work / "first.txt").write_text("from alice")
    a.create().start().wait_role("admin")
    until("alice indexed first.txt", lambda: a.status()["files"] == 1)
    address = a.cli("address")

    def enrolled(n):
        rows = json.loads(n.cli("enrollment", "devices", "--json"))
        for row in rows:
            for field in ("admin", "device", "user"):
                assert re.fullmatch("[0-9a-f]{64}", row[field]), row
        return rows

    def requests(n):
        rows = json.loads(n.cli("enrollment", "requests", "--json"))
        for row in rows:
            assert set(row) == {"user", "device", "name"}, row
            assert re.fullmatch("[0-9a-f]{64}", row["user"]), row
            assert re.fullmatch("[0-9a-f]{64}", row["device"]), row
            assert isinstance(row["name"], str), row
        return rows

    def request_access(node, name):
        out = node.cli("enroll", "--request", address, "--name", name, "--relay", "none", "--no-discovery")
        m = re.search(r"Pending approval for device ([0-9a-f]{64})\b", out)
        assert m, out
        return m.group(1)

    seed = t.node("person")
    user = json.loads(seed.cli("identity", "create", "Sam", "--json"))["id"]
    backup = seed.dir / "personal-backup"
    seed.cli("identity", "backup", str(backup))
    backup_text = backup.read_text()

    def requester(name):
        n = t.node(name)
        n.cli("identity", "recover", input=backup_text)
        return n

    assert requests(a) == []
    assert enrolled(a) == []
    assert json.loads(a.cli("enrollment", "list", "--json")) == []

    # Local names apply to invites and direct addresses, including stdin and withdrawal.
    named = t.node("named-invite")
    ticket = a.invite()
    # Inspection reads only stdin and reports the kind, never the ticket itself.
    assert named.cli("inspect-ticket", input=ticket + "\n") == "invite"
    assert named.cli("inspect-ticket", input=address + "\n") == "address"
    invalid = "puddle2invalidsecret"
    result = named.run("inspect-ticket", input=invalid + "\n")
    assert result.returncode != 0 and invalid not in result.stdout + result.stderr
    named.refusal("inspect-ticket", input="x" * 16386, contains="address too long")
    named.refusal("join", "-", input="x" * 16386, contains="invite too long")
    occupied = t.node("occupied-name")
    occupied.cli("create", "Local pool")
    original = (occupied.home / "config.json").read_bytes()
    occupied.refusal("join", ticket, "--local-name", "Local pool", contains="already have a pool")
    assert (occupied.home / "config.json").read_bytes() == original
    named.cli("join", "-", "--local-name", "Local pool", input=ticket + "\n")
    assert json.loads((named.home / "config.json").read_text())["name"] == "Local pool"
    before = (named.home / "config.json").read_bytes()
    named.refusal("join", ticket, "--local-name", "Local pool", contains="already have a pool")
    assert (named.home / "config.json").read_bytes() == before
    named.refusal("join", ticket, "--local-name", "../bad", contains="folder name")

    local = requester("local-request")
    local.cli("enroll", "--request", "-", "--local-name", "Private pool",
              "--relay", "none", "--no-discovery", input=address + "\n")
    pending = (local.home / "pending-enrollment.json").read_bytes()
    local.cli("enroll", "--request", address, "--local-name", "Private pool",
              "--relay", "none", "--no-discovery")
    assert (local.home / "pending-enrollment.json").read_bytes() == pending
    local.cli("enroll", "--withdraw", "-", "--local-name", "Private pool",
              "--relay", "none", "--no-discovery", input=address + "\n")
    assert not (local.home / "pending-enrollment.json").exists()
    assert requests(a) == []


    # Duplicate retry keeps one request and the same pending device; non-admins are refused; withdraw cancels both sides.
    w = requester("withdrawn")
    w_dev = request_access(w, "withdrawn")
    # Restart before other peers join so they all get the new address.
    a.stop()
    a.start().wait_role("admin")
    address = a.cli("address")
    assert requests(a) == [{"user": user, "device": w_dev, "name": "withdrawn"}]
    invited = t.admit(a, t.node("invited"), "editor")
    assert (w.home / "pending-enrollment.json").exists() and not (w.home / "config.json").exists()
    assert w.cli("enrollment", "pending").split()[-1] == w_dev
    w.refusal("enroll", address, "--relay", "none", "--no-discovery", contains="approval pending")
    w.refusal("enroll", "--withdraw", invited.cli("address"), "--relay", "none", "--no-discovery",
              contains="original identity, pool and admin")
    assert requests(a) == [{"user": user, "device": w_dev, "name": "withdrawn"}]
    assert request_access(w, "withdrawn") == w_dev
    assert requests(a) == [{"user": user, "device": w_dev, "name": "withdrawn"}]

    invited.refusal("enrollment", "requests", "--json", contains="only an admin")
    invited.refusal("enrollment", "approve", w_dev, "--user", user, "--role", "reader", contains="only an admin")
    invited.refusal("enrollment", "decline", w_dev, contains="only an admin")
    requester("nonadmin-try").refusal(
        "enroll", "--request", invited.cli("address"), "--name", "wrong", "--relay", "none", "--no-discovery",
        contains="only an admin",
    )
    assert requests(a) == [{"user": user, "device": w_dev, "name": "withdrawn"}]

    w.cli("enroll", "--withdraw", address, "--name", "withdrawn", "--relay", "none", "--no-discovery")
    assert requests(a) == []
    assert not (w.home / "pending-enrollment.json").exists() and not (w.home / "config.json").exists()
    assert enrolled(a) == []
    t.ok("duplicate retry, non-admin denial and withdraw behave as expected")

    # Declined requests fail on retry and keep local pending keys until cancelled explicitly.
    d = requester("declined")
    d_dev = request_access(d, "declined")
    assert requests(a) == [{"user": user, "device": d_dev, "name": "declined"}]
    a.cli("enrollment", "decline", d_dev)
    assert requests(a) == [] and enrolled(a) == []
    d.refusal("enroll", "--request", address, "--name", "declined", "--relay", "none", "--no-discovery",
              contains="declined")
    assert (d.home / "pending-enrollment.json").exists()
    assert d.cli("enrollment", "pending").split()[-1] == d_dev
    d.cli("enrollment", "cancel", d_dev)
    assert not (d.home / "pending-enrollment.json").exists() and not (d.home / "config.json").exists()
    t.ok("a declined request is refused on retry and cleared with enrollment cancel")

    # Approval admits one device without creating automatic permission; withdraw fails once approved.
    r = requester("reader")
    r_dev = request_access(r, "reader")
    assert requests(a) == [{"user": user, "device": r_dev, "name": "reader"}]
    a.refusal("enrollment", "approve", r_dev, "--user", w_dev, "--role", "admin", contains="personal ID changed")
    a.refusal("enrollment", "approve", r_dev, "--user", user, "--role", "storage", contains="storage")
    assert requests(a) == [{"user": user, "device": r_dev, "name": "reader"}]
    a.cli("enrollment", "approve", r_dev, "--user", user, "--role", "reader")
    assert requests(a) == []
    assert json.loads(a.cli("enrollment", "list", "--json")) == []
    requester("no-auto").refusal("enroll", address, "--name", "no-auto", "--relay", "none", "--no-discovery",
                                 contains="not enabled")
    r.refusal("enroll", "--withdraw", address, "--name", "reader", "--relay", "none", "--no-discovery",
              contains="already")
    assert (r.home / "pending-enrollment.json").exists()
    r.cli("enroll", "--request", address, "--name", "reader", "--relay", "none", "--no-discovery")
    assert (r.home / "config.json").exists() and not (r.home / "pending-enrollment.json").exists()

    admin_id = enrolled(a)[0]["admin"]
    assert admin_id.startswith(a.status()["id"])
    reader_row = {"user": user, "device": r_dev, "name": "reader", "role": "reader", "admin": admin_id}
    assert enrolled(a) == [reader_row]
    user_rows = {row["id"]: row for row in json.loads(a.cli("users", "list", "--json"))}
    assert user_rows[user] == {"id": user, "name": None, "role": None, "devices": 1, "issuers": 0}

    r.start().wait_role("reader").hears("alice")
    until("reader has the index", lambda: r.status()["files"] == 1)
    assert json.loads(r.cli("history", "first.txt", "--json"))["versions"]
    r.refusal("share", "first.txt", contains="only admins and editors")
    r.refusal("snapshot", "nope", contains="only read the pool")
    r.refusal("invite", contains="only an admin")
    r.refusal("enrollment", "requests", "--json", contains="only an admin")

    e = requester("editor")
    e_dev = request_access(e, "editor")
    a.cli("enrollment", "approve", e_dev, "--user", user, "--role", "editor")
    assert requests(a) == [] and json.loads(a.cli("enrollment", "list", "--json")) == []
    e.cli("enroll", "--request", address, "--name", "editor", "--relay", "none", "--no-discovery")
    assert (e.home / "config.json").exists() and not (e.home / "pending-enrollment.json").exists()

    editor_row = {"user": user, "device": e_dev, "name": "editor", "role": "editor", "admin": admin_id}
    assert enrolled(a) == sorted([reader_row, editor_row], key=lambda row: (row["user"], row["device"]))

    e.start().wait_role("editor").hears("alice")
    until("editor has the index", lambda: e.status()["files"] == 1)
    (e.work / "from-editor.txt").write_text("approved editor")
    until("everyone sees editor's file",
          lambda: a.status()["files"] == 2 and r.status()["files"] == 2 and invited.status()["files"] == 2)
    e.refusal("invite", contains="only an admin")
    e.refusal("enrollment", "requests", "--json", contains="only an admin")
    t.ok("approved reader and editor devices are attributed, grant no automatic permission, and enforce roles")

    # Revoking the identity removes its approved devices and cuts them off without affecting other members.
    assert "Removed 2" in a.cli("enrollment", "revoke", user)
    assert enrolled(a) == []
    assert "invited" in [m["name"] for m in json.loads(a.cli("members", "--json"))]
    # Removed peers can still see each other on their old key. Check the
    # active pool's membership and which devices learn about the next file.
    until("the remaining editor drops both revoked devices",
          lambda: not invited.peer("reader") and not invited.peer("editor") and invited.peer("alice"))
    (a.work / "after-revoke.txt").write_text("after")
    until("invited sees the file added after revocation", lambda: invited.status()["files"] == 3)
    assert r.status()["files"] == 2 and e.status()["files"] == 2
    a.refusal("enrollment", "revoke", user, contains="no active permission")
    t.ok("revocation removes approved devices, cuts them off, and preserves unrelated members")


def enrollment_via_storage(t):
    """A device queues and finishes an approval request through storage while the admin is offline."""
    secret_name = "storage-secret-zq7.txt"
    secret_body = b"STORAGE-SECRET-CONTENT-zq7 " * 8
    needles = [secret_name.encode(), secret_body, b"STORAGE-SECRET-CONTENT-zq7"]

    a = t.node("alice")
    (a.work / secret_name).write_bytes(secret_body)
    assert leaks(a.work, [secret_body])
    a.create().start().wait_role("admin")
    until("alice indexed the file", lambda: a.status()["files"] == 1 and a.status()["unindexed"] == 0)

    box = t.admit(a, t.node("box", flags=[]), "storage").wait_role("storage")
    until("storage holds the file",
          lambda: box.status()["cached"] >= sealed(len(secret_body)) and box.status()["files"] == 1, 60)
    a.hears("box")
    box.hears("alice")
    admin_address = a.cli("address")
    storage_address = box.cli("address")
    found = leaks(box.home, needles)
    assert not found, f"plain data on storage: {found}"

    def requests(n):
        rows = json.loads(n.cli("enrollment", "requests", "--json"))
        for row in rows:
            assert set(row) == {"user", "device", "name"}, row
            assert re.fullmatch("[0-9a-f]{64}", row["user"]), row
            assert re.fullmatch("[0-9a-f]{64}", row["device"]), row
            assert isinstance(row["name"], str), row
        return rows

    phone = t.node("phone")
    user = json.loads(phone.cli("identity", "create", "Sam", "--json"))["id"]
    backup = phone.dir / "personal-backup"
    phone.cli("identity", "backup", str(backup))

    # Stop admin; only storage stays online to queue the request and deduplicate retries.
    a.stop()
    request_args = ("enroll", "--request", admin_address, "--via-storage", storage_address,
                    "--name", "phone", "--relay", "none", "--no-discovery")
    out = phone.cli(*request_args)
    assert (phone.home / "pending-enrollment.json").exists() and not (phone.home / "config.json").exists()
    dev = phone.cli("enrollment", "pending").split()[-1]
    assert re.fullmatch("[0-9a-f]{64}", dev) and dev in out, (dev, out)

    retry = phone.cli(*request_args)
    assert (phone.home / "pending-enrollment.json").exists() and not (phone.home / "config.json").exists()
    assert phone.cli("enrollment", "pending").split()[-1] == dev and dev in retry, (dev, retry)

    box.refusal("enrollment", "requests", "--json", contains="only an admin")
    box.refusal("enrollment", "approve", dev, "--user", user, "--role", "reader", contains="only an admin")
    box.refusal("enrollment", "decline", dev, contains="only an admin")
    t.ok("only storage online queues a pending request, keeps the same device on retry, and refuses approval")

    # Restart admin while storage stays up; storage delivers the queued request and approves full IDs.
    a.start().wait_role("admin").hears("box")
    until("admin receives queued request from storage",
          lambda: requests(a) == [{"user": user, "device": dev, "name": "phone"}], 45)
    a.cli("enrollment", "approve", dev, "--user", user, "--role", "reader")
    assert requests(a) == []
    assert json.loads(a.cli("enrollment", "list", "--json")) == []

    no_auto = t.node("no-auto")
    no_auto.cli("identity", "recover", input=backup.read_text())
    no_auto.refusal("enroll", a.cli("address"), "--name", "no-auto", "--relay", "none", "--no-discovery",
                    contains="not enabled")
    user_rows = {row["id"]: row for row in json.loads(a.cli("users", "list", "--json"))}
    assert user_rows[user] == {"id": user, "name": None, "role": None, "devices": 1, "issuers": 0}
    enrolled = json.loads(a.cli("enrollment", "devices", "--json"))
    assert len(enrolled) == 1 and re.fullmatch("[0-9a-f]{64}", enrolled[0]["admin"]), enrolled
    assert enrolled[0]["admin"].startswith(a.status()["id"]), enrolled
    assert enrolled[0] == {
        "user": user, "device": dev, "name": "phone", "role": "reader", "admin": enrolled[0]["admin"],
    }
    until("storage sees approved phone membership",
          lambda: (p := box.peer("phone")) and dev.startswith(p["id"]) and p["role"] == "reader")
    t.ok("restarted admin receives the request, approves without automatic permission, and syncs membership to storage")

    # Stop admin again; phone finishes with the original addresses and reads pool files via storage.
    a.stop()
    phone.cli(*request_args)
    assert (phone.home / "config.json").exists() and not (phone.home / "pending-enrollment.json").exists()
    phone.start().wait_role("reader").hears("box")
    until("phone sees the file from storage", lambda: phone.status()["files"] == 1)
    assert not phone.status().get("waiting")
    assert json.loads(phone.cli("history", secret_name, "--json"))["versions"]
    phone.cli("keep", ".")
    until("phone downloads the file from storage", lambda: json.loads(phone.cli("keep", "--json"))[0]["complete"])
    assert json.loads(phone.cli("verify", "--json"))["verified"] == 1
    found = leaks(box.home, needles)
    assert not found, f"plain data on storage: {found}"
    t.ok("phone finishes approval via storage with admin offline and reads files with no plaintext on storage")

    # A direct withdrawal must also stop a copy that storage delivers late.
    tablet = t.node("tablet")
    other = json.loads(tablet.cli("identity", "create", "Pat", "--json"))["id"]
    out = tablet.cli("enroll", "--request", admin_address, "--via-storage", storage_address,
                     "--name", "tablet", "--relay", "none", "--no-discovery")
    tab = tablet.cli("enrollment", "pending").split()[-1]
    assert tab in out, (tab, out)
    queue = box.home / "forwarded.bin"
    stored = queue.read_bytes()
    assert len(stored) > 1
    a.start().wait_role("admin").hears("box")
    until("admin receives the tablet request", lambda: [r["device"] for r in requests(a)] == [tab], 45)
    until("storage drops the delivered request", lambda: len(queue.read_bytes()) == 1)
    tablet.cli("enroll", "--withdraw", a.cli("address"), "--relay", "none", "--no-discovery")
    assert not (tablet.home / "pending-enrollment.json").exists()
    assert requests(a) == []
    late = box.home / "forwarded.tmp"
    late.write_bytes(stored)
    os.replace(late, queue)
    until("storage delivers the late copy", lambda: len(queue.read_bytes()) == 1)
    assert requests(a) == []
    a.refusal("enrollment", "approve", tab, "--user", other, "--role", "reader", contains="no pending")
    t.ok("a direct withdrawal is not undone by a late copy from storage")


def invites(t):
    """A used-up invite is refused, readers cannot write, editors cannot invite, addresses are not invites."""
    a = t.node("alice", mount=True).create().start().wait_mounted()
    once = a.invite("editor", 1)
    b = t.node("bob", mount=True).join(once).start().wait_role("editor").wait_mounted()
    (a.mnt / "shared.txt").write_text("for everyone")
    until("bob reads it", lambda: (b.mnt / "shared.txt").read_text() == "for everyone")

    dup = t.node("dup").join(once).start()
    until("the used-up invite gets a clear answer", lambda: "already been used" in (dup.status() or {}).get("waiting", ""), 45)
    assert dup.status()["role"] is None
    t.ok("a used-up invite is refused, and the device says why")

    r = t.node("reader", mount=True)
    r.join(a.invite("reader")).start().wait_role("reader").wait_mounted()
    until("the reader reads", lambda: (r.mnt / "shared.txt").read_text() == "for everyone")
    refuses(lambda: (r.mnt / "reader-try.txt").write_text("nope"), READ_ONLY)
    refuses(lambda: os.mkdir(r.mnt / "reader-folder"), READ_ONLY)
    refuses(lambda: os.unlink(r.mnt / "shared.txt"), READ_ONLY)
    time.sleep(6)
    assert gone(a.mnt / "reader-try.txt") and gone(b.mnt / "reader-try.txt"), "a reader's write spread"
    assert gone(a.mnt / "reader-folder") and (a.mnt / "shared.txt").read_text() == "for everyone"
    t.ok("a reader sees the files, its mount is read-only, and its attempts never spread")

    b.refusal("invite", contains="only an admin can invite")
    t.ok("an editor cannot invite")

    stranger = t.node("stranger")
    stranger.refusal("join", a.cli("address"), "--name", "stranger", contains="pool's address")
    t.ok("an address is refused by join; only an invite lets a device in")
    # Expiry is not tested: it needs a clock that can be set, and the check is one line of the join.


# ---- removing members ----

def removing(t):
    """Removed devices are cut off with a new key; old invites die; only admins may remove."""
    a = t.node("alice", mount=True).create().start().wait_mounted()
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()
    c = t.admit(a, t.node("carol", mount=True)).wait_mounted()
    (a.mnt / "before-removal.txt").write_text("before")
    for n in (b, c):
        until(f"{n.name} has the file", lambda: (n.mnt / "before-removal.txt").read_text() == "before")
    unused = a.invite("editor")

    c.refusal("remove", "alice", contains="may not remove")
    t.ok("an editor cannot remove an admin")

    print("  " + a.cli("remove", "bob"))
    until("bob is told it was removed", lambda: (b.status() or {}).get("waiting") == "this device was removed from the pool", 60)
    t.ok("bob is told that it was removed")

    (a.mnt / "after-removal.txt").write_text("after")
    until("carol still syncs with the new key", lambda: (c.mnt / "after-removal.txt").read_text() == "after")
    time.sleep(8)
    assert gone(b.mnt / "after-removal.txt"), "a removed device saw a file added after its removal"
    assert "after-removal.txt" not in listing(b.mnt)
    t.ok("files added after the removal never reach the removed device; the others carry on")

    dave = t.node("dave")
    dave.join(unused).start()
    until("an old invite is refused", lambda: "cancelled because a member was removed" in (dave.status() or {}).get("waiting", ""), 45)
    t.ok("an invite made before the removal is refused")


# ---- recovery ----

def recovery(t):
    """With the recovery code, a lost pool is taken back by a new admin, and the lost admin is removed."""
    a = t.node("alice", flags=[], mount=True).create().start().wait_mounted()
    code = a.recovery
    b = t.admit(a, t.node("bob", flags=[]))
    precious = b"precious recovery content " * 4
    (a.mnt / "recovery-doc.txt").write_bytes(precious)
    until("bob holds a copy", lambda: b.status()["cached"] >= sealed(len(precious)), 45)
    b.hears("alice")
    a.stop(signal.SIGKILL)
    b.loses("alice")
    address = b.cli("address")
    t.ok("alice is killed for good; bob holds the only copy")

    other = t.node("other-owner")
    other.create()
    eve = t.node("eve")
    eve.refusal("recover", "--from", address, "--name", "eve", "--relay", "none", "--no-discovery",
                input=other.recovery + "\n", contains="another pool")
    t.ok("a recovery code from another pool is refused")

    members = len(b.status()["peers"])
    other.refusal("--pool", "e2e", "recover", "--from", address, "--name", "taken", "--relay", "none",
                  "--no-discovery", input=code + "\n", contains="already have a pool")
    time.sleep(3)  # long enough for bob to show a member it was told of
    assert len(b.status()["peers"]) == members, b.status()["peers"]
    t.ok("recovering into a home that has a pool adds no member")

    carol = t.node("carol", flags=[], mount=True)
    carol.cli("recover", "--from", address, "--name", "carol", "--relay", "none", "--no-discovery", input=code + "\n")
    carol.start().wait_role("admin").wait_mounted()
    until("carol reads the recovered file", lambda: (carol.mnt / "recovery-doc.txt").read_bytes() == precious)
    t.ok("a new device recovers the pool with the code and is an admin that reads everything")

    dave = t.node("dave", flags=[], mount=True)
    dave.join(carol.invite()).start().wait_role().wait_mounted()
    until("dave reads too", lambda: (dave.mnt / "recovery-doc.txt").read_bytes() == precious)
    t.ok("the recovered admin invites another device")

    carol.refusal("remove", "bob", "--recovery", input=other.recovery + "\n", contains="another pool")
    t.ok("a wrong code cannot remove anyone")
    print("  " + carol.cli("remove", "alice", "--recovery", input=code + "\n"))
    until("carol lists alice as removed", lambda: not any(p["name"] == "alice" for p in carol.status()["peers"]), 30)
    t.ok("the recovered admin removes the lost creator with the code")


def names(n):
    return {p["name"] for p in (n.status() or {}).get("peers", [])}


def paused(*nodes):
    """Out of contact. Stopped for good they would forget nobody, and take longer to be heard again."""
    class Paused:
        def __enter__(self):
            for n in nodes:
                n.proc.send_signal(signal.SIGSTOP)

        def __exit__(self, *_):
            for n in nodes:
                n.proc.send_signal(signal.SIGCONT)
    return Paused()


def recovery_twice(t):
    """The code used on two devices out of contact undoes both removals: that is said, and made good."""
    a = t.node("alice").create().start()
    b = t.admit(a, t.node("bob"), "admin")
    thieves = [t.admit(a, t.node(n)) for n in ("thief-one", "thief-two")]
    until("bob knows both", lambda: names(b) == {"alice", "thief-one", "thief-two"})
    for n in thieves:
        n.stop()
    for node, other, name in [(a, b, "thief-one"), (b, a, "thief-two")]:
        with paused(other):
            node.cli("remove", name, "--recovery", input=a.recovery + "\n")
            until(f"{node.name} removed it", lambda: name not in names(node))
            # Nobody has it from here yet.
            node.proc.send_signal(signal.SIGSTOP)
    for n in (a, b):
        n.proc.send_signal(signal.SIGCONT)
    for n in (a, b):
        until(f"{n.name} says that both are back", lambda: {p["name"] for p in n.status()["peers"] if p.get("removal_undone")}
              == {"thief-one", "thief-two"}, 60)
        text = n.cli("status")
        assert text.count("STILL A MEMBER") == 2 and "thief-one" in text and "thief-two" in text, text
        assert "remove it again" in n.cli("members")
        until(f"{n.name} logs it", lambda: n.log.read_text().count("STILL A MEMBER") == 2)
    t.ok("both devices name the two removals that were undone, in the status and the log")
    for name in ("thief-one", "thief-two"):
        a.cli("remove", name)
    until("both are gone everywhere", lambda: names(a) == {"bob"} and names(b) == {"alice"}, 60)
    assert "STILL A MEMBER" not in b.cli("status")
    t.ok("removed again, they stay out and the warning goes")


def restored_admin(t):
    """An admin back from a backup does not undo what it did since, and makes good what it did undo."""
    a = t.node("alice").create().start()
    b = t.admit(a, t.node("bob"), "admin")
    thief = t.admit(a, t.node("thief"))
    until("bob knows the thief", lambda: "thief" in names(b))
    thief.stop()
    a.stop()
    backup = a.dir / "backup"
    shutil.copytree(a.home, backup, symlinks=True, copy_function=shutil.copy2, ignore=shutil.ignore_patterns("*.sock"))

    def restore():
        a.stop()
        shutil.rmtree(a.home)
        shutil.copytree(backup, a.home, symlinks=True, copy_function=shutil.copy2)

    a.start().hears("bob")
    a.cli("remove", "thief")
    until("bob hears of the removal", lambda: "thief" not in names(b))
    with paused(b):
        restore()
        a.start()
        assert "thief" in names(a)
        a.refusal("invite", contains="restored from a backup")
        assert "restored from a backup" in a.status()["notice"] and "restored from a backup" in a.cli("status")
        carol = t.node("carol")
        carol.refusal("recover", "--from", a.cli("address"), "--name", "carol", "--relay", "none", "--no-discovery",
                      input=a.recovery + "\n", contains="restored from a backup")
        t.ok("a restored admin signs nothing while it has heard from nobody")
    until("alice hears of her own removal", lambda: "thief" not in names(a) and "notice" not in a.status(), 60)
    a.invite()
    time.sleep(3)
    assert "thief" not in names(a) | names(b)
    t.ok("it does once it has heard from another member, and the removal stands")

    with paused(b):
        restore()
        a.start()
        a.cli("members", "--alone")  # which is not true, so the next number was used before
        a.invite()
    until("alice removes the thief again", lambda: "removal made on this device did not count" in a.log.read_text(), 60)
    until("both agree", lambda: names(a) == {"bob"} and names(b) == {"alice"})
    (a.work / "after.txt").write_text("after")
    until("bob has the new key", lambda: b.status()["files"] == 1)
    t.ok("a removal that it undid all the same is made again by itself")


def unlisted(t):
    """Let in by a device that is removed before the admin heard of it: the new device is told."""
    a = t.node("alice").create().start()
    b = t.admit(a, t.node("bob"))
    a.hears("bob")
    ticket = a.invite()
    until("bob knows the invite", lambda: (a.home / "members.bin").read_bytes() == (b.home / "members.bin").read_bytes())
    # Paused keeps the address that carol gets with the invite.
    with paused(a):
        c = t.node("carol").join(ticket).start().wait_role("editor")
        until("carol has the key", lambda: not c.status().get("waiting"))
        (c.work / "mine.txt").write_text("mine")
        c.settled()
        c.stop()
        b.stop(signal.SIGKILL)
    a.cli("remove", "bob")
    c.start()
    until("carol is told", lambda: "do not have it in their member list" in c.status().get("notice", ""), 60)
    assert "do not have it in their member list" in c.cli("status")
    assert c.status()["role"] == "editor" and not c.status()["waiting"], "it goes on, as bob might still come back"
    t.ok("a device that the others do not know is told that its changes are not shared")
    # Waits for nothing when told to, and nothing is lost.
    c.cli("leave", "--force")
    assert [p.read_text() for p in c.dir.rglob("mine.txt")] == ["mine"]
    t.ok("leaving saves its files")


def storage_full(t):
    """A full storage member retains a required history copy until its limit increases."""
    if not knows("PUDDLE_TEST_RECENT_SECS"):
        raise Skip("needs a debug build, or it would wait a minute for each file")
    a = t.node("alice", flags=[])
    one, two, three = (os.urandom(3 * MB) for _ in range(3))
    (a.work / "video").write_bytes(one)
    a.create().start()
    box = t.node("box", flags=[])
    box.extra_env["PUDDLE_TEST_RECENT_SECS"] = "2"
    t.admit(a, box, "storage")
    until("the storage member holds the video", lambda: box.status()["cached"] == sealed(len(one)) and a.status()["shared"] == 1, 60)
    box.cli("set", "--cache", "5M")
    until("the limit applies", lambda: box.status()["cache_limit"] == 5 * MB)
    (a.work / "video").write_bytes(two)
    until("no space for the new version", lambda: box.status()["files"] == 2 and box.status()["no_room"] == 1
          and a.status()["unindexed"] == 0 and a.status()["only_here"] == 1, 60)
    assert "No room here for 1 blob" in box.cli("status")
    (a.work / "other").write_bytes(three)
    until("both current files await copies", lambda: a.status()["only_here"] == 2 and box.status()["files"] == 3, 60)
    time.sleep(8)
    assert box.status()["cached"] == sealed(len(one)) and a.status()["only_here"] == 2, (a.status(), box.status())
    t.ok("the only other copy of the old version stays protected under pressure")
    box.cli("set", "--cache", "20M")
    until("everything fits", lambda: box.status()["cached"] == 3 * sealed(len(one)) and box.status()["no_room"] == 0, 60)
    t.ok("with more room it holds every version again")


def code_on_storage(t):
    """A storage device refuses the recovery code before anybody types it, and does not look at one it gets."""
    a = t.node("alice").create().start()
    box = t.admit(a, t.node("box"), "storage")
    invited = t.node("invited")
    invited.join(a.invite("storage"))
    recover = ["recover", "--from", a.cli("address"), "--name", "new", "--relay", "none", "--no-discovery"]
    for node, command in ((box, ["remove", "alice", "--recovery"]), (box, recover), (invited, recover)):
        # Nothing is typed, and it does not wait for that.
        p = subprocess.Popen([node.binary, "--home", str(node.home), *command], env=node.env(), text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            p.wait(20 * SLOW)
            out, err = p.stdout.read(), p.stderr.read()
            assert p.returncode != 0 and "never enter its recovery code here" in err and not out, (command, out, err)
        finally:
            p.kill()
            p.wait()
    assert {p["name"] for p in box.status()["peers"]} == {"alice"}
    t.ok("neither puddle remove nor puddle recover asks for the code there")
    box.refusal(*recover, "--check", contains="never enter its recovery code here")
    other = t.node("other")
    other.cli("join", a.invite("editor"), "--local-name", "pending")
    other.cli(*recover, "--check")
    t.ok("the Mac app can ask that first, and a device invited to read the files may have the code")
    # It still works on a device that can read the files.
    print("  " + a.cli("remove", "box", "--recovery", input=a.recovery + "\n"))
    t.ok("a device with the key takes it")


def storage_recovery(t):
    """Only a restarted storage device and the paper recovery code survive."""
    need_volume()  # the replacement mounts at the end; skip before the first ok line
    # Import before starting. The lost laptop never comes back to unmount
    # its dead mount, and the replacement still reads through its mount.
    a = t.node("laptop")
    files = {"notes.txt": b"private family notes for recovery", "photos/trip.bin": os.urandom(2 * MB + 17)}
    (a.work / "photos").mkdir()
    for path, data in files.items():
        (a.work / path).write_bytes(data)
    a.create().start()
    box = t.node("box", flags=[])
    box.join(a.invite("storage")).start().wait_role("storage")
    total = sum(sealed(len(data)) for data in files.values())
    until("storage holds both files", lambda: box.status()["cached"] >= total, 60)
    a.stop(signal.SIGKILL)
    box.stop()
    box.start().wait_role("storage")
    t.ok("the only surviving device restarts without a key")

    new = t.node("replacement", flags=[], mount=True)
    new.cli("recover", "--from", box.cli("address"), "--name", new.name,
            "--relay", "none", "--no-discovery", input=a.recovery + "\n")
    new.start().wait_role("admin").wait_mounted()
    for path, data in files.items():
        until("replacement reads " + path, lambda: (new.mnt / path).read_bytes() == data, 60)
    until("replacement has complete copies", lambda: new.status()["cached"] >= total, 60)
    assert not leaks(box.home, [b"notes.txt", b"trip.bin", files["notes.txt"], files["photos/trip.bin"][:512]])
    box.stop()
    new.stop()
    new.start().wait_role("admin").wait_mounted()
    for path, data in files.items():
        assert (new.mnt / path).read_bytes() == data
    t.ok("the replacement admin reads every byte after restarting offline")


# ---- leaving ----

def leaving(t):
    """`puddle leave` refuses while files exist only here, then moves them out decrypted."""
    need_volume()  # bob's plain start mounts every pool it knows
    a = t.node("alice")
    (a.work / "note.txt").write_text("from alice")
    a.create().start()
    c = t.node("carol", flags=[], mount=True)
    b = t.node("bob", flags=[])  # bob runs a plain `puddle start`, which is what this tests
    mnt, log = b.dir / ROOT_OF_POOLS, b.dir / "log"
    (b.work / "docs/deep").mkdir(parents=True)
    (b.work / "docs/deep/nested.txt").write_text("nested")
    (b.work / ".dotfile").write_text("dot")
    (b.work / "bobs.txt").write_text("bob's own")
    (b.work / "data.bin").write_bytes(os.urandom(2 * MB))
    expected_all = {p.relative_to(b.work): sha(p) for p in b.work.rglob("*") if p.is_file()}

    def leave(*args):
        return subprocess.run([BIN, "--home", str(b.home), *args], capture_output=True, text=True, env=b.env(), timeout=120)

    try:
        b.cli("join", a.invite(), "--name", "bob")  # the first pool lives in the base home
        b.cli("create", "other", "--name", "bob")  # the second lives in pools/other
        b.proc = subprocess.Popen([BIN, "--home", str(b.home), "start", "--relay", "none", "--no-discovery"],
                                  stdout=open(log, "a"), stderr=subprocess.STDOUT, env=b.env())
        until("both pools mounted", lambda: os.path.ismount(mnt / "e2e") and os.path.ismount(mnt / "other"))
        (mnt / "other/mine.txt").write_text("only in other")
        until("alice's note", lambda: (mnt / "e2e/note.txt").read_text() == "from alice")
        until("bob's files are shared", lambda: b.status()["only_here"] == 4)

        b.cli("--pool", "e2e", "keep", "bobs.txt")
        assert (b.home / "keep.json").exists()
        r = leave("leave")
        assert r.returncode and "choose one with --pool" in r.stderr, r.stderr
        r = leave("--pool", "e2e", "leave")
        msg = r.stderr.strip()
        assert r.returncode and "\n" not in msg and "--force" in msg and "only on this device" in msg, r.stderr
        assert os.path.ismount(mnt / "e2e") and not (b.home / "leaving").exists()
        assert (mnt / "e2e/note.txt").read_text() == "from alice"
        t.ok("leave refuses while files exist only here, and everything stays mounted")

        c.join(a.invite()).start()
        until("carol copies bob's files", lambda: b.status()["only_here"] == 0, 60)
        t.ok("carol copies bob's files, so nothing is only on bob any more")

        dest = b.dir / "e2e (left puddle)"
        done = leave("--pool", "e2e", "leave", "--files-to", str(b.dir))
        assert done.returncode == 0, done.stderr
        assert not (b.home / "keep.json").exists()
        assert done.stdout.startswith('Left "e2e".') and str(dest) in done.stdout, done.stdout
        moved = {p.relative_to(dest): sha(p) for p in dest.rglob("*") if p.is_file()}
        for rel, digest in expected_all.items():
            assert moved.get(rel) == digest, f"{rel} was not saved decrypted: {moved.get(rel)} != {digest}"
        assert not os.path.ismount(mnt / "e2e") and not (mnt / "e2e").exists()
        assert os.path.ismount(mnt / "other") and (mnt / "other/mine.txt").read_text() == "only in other"
        t.ok("leave moves your files out decrypted, dotfile and nested folder included; the other pool still runs")

        time.sleep(3)  # several supervisor scans: the left pool must stay down
        assert not os.path.ismount(mnt / "e2e") and not (b.home / "status.json").exists()
        assert not (b.home / "config.json").exists() and [p["name"] for p in json.loads(b.cli("pools", "--json"))] == ["other"]
        assert b.proc.poll() is None
        until("carol still reads the files", lambda: sha(c.mnt / "data.bin") == expected_all[pathlib.Path("data.bin")]
              and (c.mnt / "docs/deep/nested.txt").read_text() == "nested", 40)
        until("carol knows she has the last copies", lambda: c.status()["last_copies"] == 4, 40)
        assert 'Pool "other"' in b.cli("set"), "commands without --pool should fall back to the remaining pool"
        t.ok("the supervisor does not restart the left pool; the device that copied the files still reads them")

        assert b.cli("join", a.invite(), "--name", "bob").startswith('Joining "e2e"')
        until("rejoined pool mounts", lambda: os.path.ismount(mnt / "e2e") and (mnt / "e2e/note.txt").read_text() == "from alice", 40)
        t.ok("the left pool can be joined again")

        b.stop()
        r = leave("--pool", "e2e", "leave")
        assert r.returncode and "start puddle first" in r.stderr and "--force" in r.stderr, r.stderr
        (b.home / "leaving").touch()  # as if a leave was interrupted
        r = subprocess.run([BIN, "--home", str(b.home), "--pool", "e2e", "start", "--relay", "none", "--no-discovery", "--no-mount"],
                           capture_output=True, text=True, env=b.env(), timeout=60)
        assert r.returncode and "leaving this pool was interrupted" in r.stderr and "leave --force" in r.stderr, r.stderr
        r = leave("--pool", "e2e", "leave", "--force", "--files-to", str(b.dir))
        assert r.returncode == 0 and not (b.home / "config.json").exists() and not (b.home / "leaving").exists(), r.stderr
        assert all(sha(dest / p) == h for p, h in expected_all.items()), "the first leave's files went missing"
        t.ok("a stopped pool is not left without --force, and --force finishes an interrupted leave")

        b.proc = subprocess.Popen([BIN, "--home", str(b.home), "start", "--relay", "none", "--no-discovery"],
                                  stdout=open(log, "a"), stderr=subprocess.STDOUT, env=b.env())
        until("other mounts again", lambda: os.path.ismount(mnt / "other"))
        blocked = b.dir / "blocked"
        blocked.mkdir(mode=0o500)
        r = leave("leave", "--force", "--files-to", str(blocked))
        assert r.returncode and not (b.home / "pools/other/leaving").exists(), r.stdout
        until("a leave that cannot move the files changes nothing",
              lambda: os.path.ismount(mnt / "other") and (mnt / "other/mine.txt").read_text() == "only in other", 45)
        r = leave("leave", "--force")
        assert r.returncode == 0 and (b.dir / "other (left puddle)/mine.txt").read_text() == "only in other", r.stderr
        assert not (b.home / "pools/other").exists() and (b.home / "start.lock").exists() and b.proc.poll() is None
        t.ok("a failed move leaves the pool running; --force keeps files that existed only here")
    finally:
        b.stop()


def leaving_unmerged(t):
    """A storage device holds the contents but cannot name them: `puddle leave` waits for a device with the key."""
    a = t.node("alice").create().start()
    box = t.admit(a, t.node("box"), "storage")
    b = t.admit(a, t.node("bob", flags=[]))
    b.stop()
    (a.work / "note.txt").write_text("written while bob is away")
    until("the box holds a copy", lambda: a.status()["only_here"] == 0 and a.status()["unindexed"] == 0, 60)

    def leave():
        return subprocess.run([BIN, "--home", str(a.home), "leave", "--files-to", str(a.dir)],
                              env=a.env(), capture_output=True, text=True, timeout=120)

    r = leave()
    assert r.returncode and "have not reached another device that can edit" in r.stderr and "--force" in r.stderr, r.stderr
    assert not (a.home / "leaving").exists()
    t.ok("leave refuses while only a storage device has copies of a new file")

    b.start()
    left = []
    until("bob has the list, and alice can leave", lambda: left.append(leave()) or left[-1].returncode == 0, 90)
    assert (a.dir / "e2e (left puddle)/note.txt").read_text() == "written while bob is away"
    a.proc.wait(30)
    a.proc = None
    until("bob still knows the file", lambda: b.status()["files"] == 1 and len(b.status()["peers"]) == 1)
    t.ok("once another editor has them, leave goes ahead and the pool keeps the file")


def leaving_interrupted(t):
    """A leave that is killed halfway loses nothing, nor do names a disk cannot tell apart, nor
    does a damaged copy of one file cost the others."""
    a = t.node("alice").create().start()
    data = os.urandom(MB) * 300
    (a.work / "big.bin").write_bytes(data)
    (a.work / "Readme.txt").write_text("from alice")
    (a.work / "damaged.bin").write_bytes(os.urandom(900_000))
    b = t.admit(a, t.node("bob", flags=[]))
    until("bob copies them", lambda: b.status()["files"] == 3 and b.status()["cached"] > 0
          and (a.peer("bob") or {}).get("files") == 3 and a.status()["only_here"] == 0, 90)
    a.stop()
    (b.work / "README.txt").write_text("from bob")
    until("bob's file is shared", lambda: b.status()["files"] == 4 and b.status()["unindexed"] == 0)
    blob, = (f for f in (b.home / "blobs/data").glob("*.data") if f.stat().st_size == sealed(900_000))
    with open(blob, "r+b") as f:
        f.seek(100_000)
        f.write(b"damage")
    dest = b.dir / "e2e (left puddle)"
    args = [BIN, "--home", str(b.home), "--pool", "e2e", "leave", "--force", "--files-to", str(b.dir)]
    p = subprocess.Popen(args, env=b.env(), stdout=subprocess.DEVNULL)

    def written():
        return max(f.stat().st_size for f in [*dest.glob(".puddle-unfinished-*"), *dest.glob("big.bin")])
    until("a file is half written", lambda: written() > MB, 60)
    p.kill()
    p.wait()
    assert written() < len(data), "too late to interrupt it"
    b.proc = None
    r = subprocess.run(args, env=b.env(), capture_output=True, text=True, timeout=120)
    assert r.returncode and "damaged.bin" in r.stderr and "--lose-unsaved" in r.stderr, r.stderr
    assert blob.exists() and (b.home / "config.json").exists(), "deleted before all was saved"
    assert (dest / "big.bin").read_bytes() == data, "cut short"
    t.ok("trying again after a kill saves the interrupted file in full, and a damaged one deletes nothing")
    r = subprocess.run([*args, "--lose-unsaved"], env=b.env(), capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and "damaged.bin" in r.stdout and not blob.exists(), (r.stdout, r.stderr)
    found = sorted(p.read_text() for p in dest.iterdir() if p.name != "big.bin")
    assert found == ["from alice", "from bob"], (found, r.stdout)
    print("  " + r.stdout.strip())
    t.ok("Readme.txt and README.txt are both saved")


def coming_back(t):
    """Killed twice, back from a wrong clock, back from a backup: a device is always heard again."""
    a = t.node("alice").create().start()
    b = t.admit(a, t.node("bob"))

    # Twice, because the first restart left a dead address behind that the second ran into.
    # No third device yet: it would pass bob's changes on.
    for n in range(2):
        a.hears("bob")
        b.hears("alice")
        until("bob connects directly to alice", lambda: b.peer("alice").get("connection") == "direct")
        assert ", direct" in b.cli("members")
        assert ", direct" in b.cli("status")
        time.sleep(3)  # until the connections between them have settled
        b.stop(signal.SIGKILL)
        b.start()
        (b.work / f"after-{n}.txt").write_text(f"restart {n}")
        until(f"alice hears bob after restart {n}", lambda: a.status()["files"] == n + 1, 60)
    t.ok("a device that is killed and restarted is heard again, more than once")

    c = t.admit(a, t.node("carol"))
    env = c.env
    c.stop()
    c.env = lambda: {**env(), "PUDDLE_TEST_CLOCK_AHEAD_MS": str(400 * 86400 * 1000)}
    c.start()
    until("carol is on", lambda: c.peer("alice")["online"])
    if c.status()["updated"] > (time.time() + 86400) * 1000:  # not in a release build
        (c.work / "ahead.txt").write_text("x")
        until("alice hears carol", lambda: a.status()["files"] == 3)
        c.stop()
        c.env = env
        c.start()
        (c.work / "corrected.txt").write_text("y")
        until("alice hears carol with the right time", lambda: a.status()["files"] == 4, 60)
        t.ok("a device is heard again after its clock was a year ahead")
    c.env = env

    (b.work / "doc.txt").write_text("v1")
    files = a.status()["files"] + 1
    until("alice has doc.txt", lambda: a.status()["files"] == files)
    until("nothing left to publish", lambda: b.status()["unindexed"] == 0)
    b.stop()
    backup = b.dir / "backup"
    shutil.copytree(b.home, backup, symlinks=True, copy_function=shutil.copy2, ignore=shutil.ignore_patterns("*.sock"))
    b.start().hears("alice")
    for text in ["v2", "v3"]:
        (b.work / "doc.txt").write_text(text)
        until(f"alice has {text}", lambda: len(json.loads(a.cli("history", "doc.txt", "--json"))["versions"]) == int(text[1]))
    b.stop()
    shutil.rmtree(b.home)
    backup.rename(b.home)
    # Published before hearing from anybody, so not knowing of v2 and v3.
    # Paused rather than stopped: they keep the addresses that bob knows.
    for node in [a, c]:
        node.proc.send_signal(signal.SIGSTOP)
    try:
        (b.work / "doc.txt").write_text("written after restoring")
        b.start()
        until("the edit is in bob's list", lambda: b.status()["unindexed"] == 0
              and len(json.loads(b.cli("history", "doc.txt", "--json"))["versions"]) == 2)
    finally:
        for node in [a, c]:
            node.proc.send_signal(signal.SIGCONT)
    until("both versions are shown", lambda: a.status()["files"] == files + 1, 60)
    t.ok("an edit made on a restored backup survives next to the newer version")


def mass_deletion(t):
    """Deleting much of the pool stops until the user answers, and can be taken back."""
    a = t.node("alice", mount=True)
    names = [f"photos/{i:03}" for i in range(130)]
    (a.work / "photos").mkdir()
    for name in names:
        (a.work / name).write_text(name)
    a.create().start().wait_mounted()
    b = t.admit(a, t.node("bob"))
    until("both have the files", lambda: a.status()["files"] == b.status()["files"] == 130)
    a.settled()

    def delete():
        gone = 0
        for name in names:
            if (a.mnt / name).exists():
                try:
                    (a.mnt / name).unlink()
                    gone += 1
                except OSError as e:
                    assert e.errno in {errno.EPERM, errno.EACCES}, e
        return gone

    assert delete() == 100
    until("the pause shows", lambda: a.status()["deletes_paused"] == 100)
    # A trash folder is no way around it, and everything else goes on.
    (a.mnt / ".Trash").mkdir()
    refuses(lambda: (a.mnt / names[-1]).rename(a.mnt / ".Trash/x"), {errno.EPERM, errno.EACCES})
    (a.mnt / names[-1]).write_text("edited")
    (a.mnt / names[-2]).rename(a.mnt / "photos/renamed")
    (a.mnt / names[0]).write_text("a new file under an old name")
    until("the other device sees what was deleted", lambda: b.status()["files"] == 31, 60)
    assert "Deleting is paused" in a.cli("deletes")
    t.ok("deleting stops after 100 files; edits and renames go on")

    a.settled()
    assert "Brought back 99 files. 1 were left" in a.cli("deletes", "undo")
    # macOS hears of files that come back a moment later.
    until("the files are back", lambda: all((a.mnt / n).exists() for n in names[1:100]))
    assert [(a.mnt / n).read_text() for n in names[1:100]] == names[1:100]
    assert (a.mnt / names[0]).read_text() == "a new file under an old name"
    until("all are counted again", lambda: a.status()["files"] == 130)
    until("nothing is paused", lambda: a.status()["deletes_paused"] is None)
    until("the other device has them back", lambda: b.status()["files"] == 130)
    t.ok("undo brings back exactly those files and keeps a newer one with the same name")

    a.cli("deletes", "allow")
    assert delete() == 129  # all but the renamed one
    until("the deletions are shared", lambda: b.status()["files"] == 1)
    t.ok("once allowed, everything can be deleted")



def mass_overwrite(t):
    """Changing much of the pool stops until the user answers, and can be taken back."""
    a = t.node("alice", mount=True)
    names = [f"photos/{i:03}" for i in range(130)]
    (a.work / "photos").mkdir()
    for name in names:
        (a.work / name).write_text(name)
    a.create().start().wait_mounted()
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()
    until("both have the files", lambda: a.status()["files"] == b.status()["files"] == 130)
    a.settled()

    def scramble(i, name):
        """In place, by a rename over it, or in place and then under another name."""
        if i % 3 == 1:
            (a.mnt / "photos/new").write_text(f"scrambled {name}")
            (a.mnt / "photos/new").rename(a.mnt / name)
        else:
            (a.mnt / name).write_text(f"scrambled {name}")
            if i % 3 == 2:
                (a.mnt / name).rename(a.mnt / f"{name}.locked")

    denied = {errno.EPERM, errno.EACCES}
    for i, name in enumerate(names[:100]):
        scramble(i, name)
    for name in names[100:]:
        refuses(lambda: (a.mnt / name).write_text("scrambled"), denied)
    until("the pause shows", lambda: a.status()["overwrites_paused"] == 100)
    refuses(lambda: (a.mnt / "photos/new").write_text("x") and (a.mnt / "photos/new").rename(a.mnt / names[-1]), denied)
    assert (a.mnt / names[-1]).read_text() == names[-1], "a refused change must not empty the file"
    (a.mnt / names[0]).write_text("changed once more")
    (a.mnt / "photos/added").write_text("a new file")
    (a.mnt / names[-1]).rename(a.mnt / "photos/renamed")
    (a.mnt / names[-2]).unlink()
    assert "Changing files is paused" in a.cli("overwrites")
    t.ok("changing files stops after 100; new files, renames and deletions go on")

    until("the other device has the changes", lambda: (b.mnt / names[0]).read_text() == "changed once more", 60)
    a.settled()
    until("they are shared", lambda: b.status()["files"] == a.status()["files"], 60)
    (b.mnt / names[3]).write_text("edited by bob")
    until("alice sees an edit made there", lambda: (a.mnt / names[3]).read_text() == "edited by bob", 60)
    said = a.cli("overwrites", "undo")
    assert "Put back 99 files. 1 were left" in said, said
    kept = [n for n in names[:100] if n != names[3]]
    for node in [a, b]:
        until("the old contents are back", lambda: all((node.mnt / n).exists() and (node.mnt / n).read_text() == n for n in kept), 60)
        assert (node.mnt / names[3]).read_text() == "edited by bob"
    assert "changed" not in (a.mnt / names[0]).read_text()
    assert len(json.loads(a.cli("history", names[0], "--json"))["versions"]) >= 2
    until("nothing is paused", lambda: a.status()["overwrites_paused"] is None)
    t.ok("undo puts back what the files held, also after a rename, and keeps an edit made elsewhere")

    a.cli("overwrites", "allow")
    for name in names[:-2]:
        (a.mnt / name).write_text("on purpose")
    until("the changes are shared", lambda: (b.mnt / names[-3]).read_text() == "on purpose", 60)
    t.ok("once allowed, everything can be changed")


# ---- snapshots ----

def snapshots(t):
    """Snapshots are shared, read-only, survive a restart, and any editor can delete one."""
    a = t.node("alice", flags=[])
    (a.work / "note").write_text("original")
    a.create().start()
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()
    (b.mnt / "local").write_text("mine")
    until("both indexed", lambda: a.status()["files"] == 2)
    a.settled()
    a.cli("snapshot", "v1")
    until("snapshot arrives", lambda: "v1" in b.cli("snapshot").split())
    a.stop()
    a.mount = True
    a.start().wait_mounted()
    (a.mnt / "note").write_text("new version")
    (b.mnt / "local").write_text("changed")
    until("live edit", lambda: (b.mnt / "note").read_text() == "new version")
    b.cli("checkout", "v1")
    until("snapshot", lambda: (b.mnt / "note").read_text() == "original" and (b.mnt / "local").read_text() == "mine")
    refuses(lambda: (b.mnt / "new").mkdir())
    refuses(lambda: (b.mnt / "local").unlink())
    refuses(lambda: (b.mnt / "local").write_text("bad"))
    t.ok("a snapshot is shared and read-only on the other device")
    b.refusal("checkout", "missing", contains="there is no snapshot named")
    listed = b.cli("snapshot")
    assert "* v1" in listed
    alias = b.run("tag")
    assert alias.returncode == 0 and alias.stdout.strip() == listed
    assert alias.stderr.strip() == "Use `puddle snapshot` instead of `puddle tag`."
    b.stop()
    b.start().wait_mounted()
    assert (b.mnt / "local").read_text() == "mine"
    b.cli("checkout", "HEAD")
    until("live again", lambda: (b.mnt / "local").read_text() == "changed")
    # macOS keeps the folder's permissions for a moment, and refuses by itself until it hears.
    def writable():
        try:
            (b.mnt / "new").mkdir()
        except PermissionError:
            return False
        return True
    until("the folder is writable again", writable, 5)
    t.ok("the snapshot survives a restart; HEAD brings back the live, writable pool")

    b.cli("snapshot", "-d", "v1")
    until("alice sees the snapshot deleted by bob", lambda: "v1" not in a.cli("snapshot").split())
    t.ok("an editor other than the author deletes a snapshot")


def tag_replication(t):
    """A replica keeps a deleted file for an old snapshot and serves it to a newcomer."""
    creator = t.node("creator", flags=[], mount=True).create().start().wait_mounted()
    replica = t.admit(creator, t.node("replica", flags=[]), role="admin")
    text = b"historical content " * 6
    (creator.mnt / "history.txt").write_bytes(text)
    (creator.mnt / "empty").touch()
    until("replica has the file", lambda: replica.status()["files"] == 2)
    creator.settled()
    creator.cli("snapshot", "v1")
    (creator.mnt / "history.txt").unlink()
    (creator.mnt / "empty").unlink()
    until("live file gone", lambda: creator.status()["files"] == 0)
    until("the snapshot and the deletion reach the replica",
          lambda: "v1" in replica.cli("snapshot").split() and replica.status()["files"] == 0)
    # The two live files alone meet a byte threshold before the manifest arrives.
    until("replica has both files and the snapshot manifest",
          lambda: json.loads(replica.cli("verify", "--json"))["verified"] == 3, 45)
    creator.stop()
    replica.stop()
    replica.start()
    assert "v1" in replica.cli("snapshot")

    newcomer = t.node("newcomer", mount=True)
    newcomer.join(replica.invite()).start().wait_role().wait_mounted()
    until("snapshot is available from replica", lambda: "v1" in newcomer.cli("snapshot"), 45)
    newcomer.hears("replica")
    newcomer.cli("checkout", "v1")
    until("historical content restored", lambda: (newcomer.mnt / "history.txt").read_bytes() == text, 45)
    assert (newcomer.mnt / "empty").read_bytes() == b""
    t.ok("a replica keeps a deleted file for a snapshot and serves it to a newcomer")


# ---- supervisor ----

def every_pool(t):
    """Plain `puddle start`, without discovery so tests never touch the DHT."""
    need_volume()  # a plain start mounts every pool it knows
    a = t.node("alice").create().start()
    (a.work / "note").write_text("from alice")
    until("alice's note is shared", lambda: a.status()["files"] == 1)
    b = t.node("bob", flags=[])
    log, mnt = b.dir / "log", b.dir / ROOT_OF_POOLS
    # Finder can leave a .DS_Store beside the pools.
    folders = lambda: [p for p in mnt.iterdir() if p.name != ".DS_Store"]

    def start():
        b.proc = subprocess.Popen([BIN, "--home", str(b.home), "start", "--relay", "none", "--no-discovery"],
                                  stdout=open(log, "a"), stderr=subprocess.STDOUT, env=b.env())
        until("supervisor holds its lock", lambda: (b.home / "start.lock").exists())

    def pools():
        try:
            return sorted(s["pool"] for s in json.loads(b.cli("status", "--json")))
        except RuntimeError:
            return []

    def disk(path):
        v = os.statvfs(path)
        return v.f_blocks * v.f_frsize

    old = b.dir / "puddle"
    if sys.platform == "darwin":
        # What an older puddle leaves behind, one with a file saved while it was not mounted.
        (old / "e2e").mkdir(parents=True)
        (old / "second").mkdir()
        (old / "second/stray").touch()
    try:
        start()
        time.sleep(1)
        assert "running puddle" in b.cli("join", a.invite(), "--name", "bob")
        until("joined pool mounts itself", lambda: (mnt / "e2e/note").read_text() == "from alice")
        assert disk(mnt / "e2e") == disk(b.home), "the mount does not show the size of the disk"
        t.ok("a pool joined while puddle runs is mounted and synced, and shows the space on the disk")
        if sys.platform == "darwin":
            # Finder can briefly hold the new volume open. Retry only EBUSY,
            # without forcing an eject or hiding any other mount failure.
            def eject():
                r = subprocess.run(["/sbin/umount", str(mnt / "e2e")], capture_output=True,
                                   text=True, env={**b.env(), "LC_ALL": "C"})
                if r.returncode and "Resource busy" in r.stderr:
                    return False
                assert r.returncode == 0, r.stderr
                return True
            until("Finder releases the volume for eject", eject, 10)
            until("ejected pool mounts again", lambda: (mnt / "e2e/note").read_text() == "from alice")
            t.ok("a pool ejected in Finder comes back")
        mine = lambda: next((s for s in json.loads(b.cli("status", "--json")) if s["pool"] == "e2e"), {})
        with open(mnt / "e2e/note") as held:
            assert "Not mounted" in b.cli("--pool", "e2e", "set", "--mount", "off")
            until("the setting reaches the pool", lambda: mine().get("mount_on") is False, 10)
            time.sleep(4)  # more than one attempt
            assert held.read() == "from alice" and mine()["mount"], "a pool in use was unmounted"
        until("the pool is unmounted", lambda: mine().get("mount", "") is None and not (mnt / "e2e").exists())
        (a.work / "later").write_text("while unmounted")
        until("an unmounted pool still syncs", lambda: mine().get("files") == 2)
        b.stop()
        start()
        until("the pool runs again", lambda: mine().get("files") == 2)
        time.sleep(3)
        assert mine()["mount"] is None and not (mnt / "e2e").exists(), "a restart mounted the pool"
        b.cli("--pool", "e2e", "set", "--mount", "on")
        until("the pool is mounted again", lambda: (mnt / "e2e/later").read_text() == "while unmounted")
        t.ok("set --mount off waits for open files, lasts through a restart, and the pool keeps syncing")
        b.stop(signal.SIGKILL)
        b.cli("--pool", "e2e", "set", "--mount", "off")
        start()
        # List the parent, since even stat on a dead mount can fail.
        until("restart clears the dead mount", lambda: mine().get("mount_on") is False and not folders())
        assert mine()["mount"] is None
        b.cli("--pool", "e2e", "set", "--mount", "on")
        until("the pool mounts after the crash", lambda: (mnt / "e2e/later").read_text() == "while unmounted")
        t.ok("a pool switched off after a crash leaves no dead mount on restart")
        (mnt / "blocked").mkdir()
        (mnt / "blocked/file").touch()
        b.cli("create", "blocked", "--name", "bob")
        b.cli("create", "second", "--name", "bob")
        until("second pool mounts", lambda: os.path.ismount(mnt / "second"))
        until("failure is reported", lambda: "is not empty" in log.read_text())
        infos = lambda: {p["name"]: p for p in json.loads(b.cli("pools", "--json"))}
        until("the pool says why", lambda: "is not empty" in (infos()["blocked"]["error"] or ""))
        info = infos()
        if sys.platform == "darwin":
            assert info["blocked"]["status"] is None
        else:
            # Without its folder the pool still runs, and says why it has none.
            assert info["blocked"]["status"]["mount"] is None
            assert "running without its folder" in b.cli("pools")
        assert info["e2e"]["error"] is None and info["e2e"]["status"]["mount"] == str(mnt / "e2e")
        assert (mnt / "e2e/note").read_text() == "from alice"
        (mnt / "blocked/file").unlink()
        until("failed pool is retried", lambda: os.path.ismount(mnt / "blocked"), 45)
        until("the failure is gone", lambda: all(p["error"] is None for p in json.loads(b.cli("pools", "--json"))))
        until("all pools in status", lambda: pools() == ["blocked", "e2e", "second"])
        if sys.platform == "darwin":
            assert not (old / "e2e").exists() and (old / "second/stray").exists()
            assert "holds files that are not in the pool" in log.read_text()
        t.ok("a failing pool leaves the others alone and recovers")
        try:
            b.cli("start", "--no-discovery", "--no-mount")
        except RuntimeError as e:
            assert "already running" in str(e)
        else:
            raise AssertionError("second supervisor started")
        b.stop()
        assert b.proc.returncode == 0 and not folders(), "folders that look like pools are left"
        assert "puddle start" in b.cli("create", "third", "--name", "bob")
        start()
        until("known pools start", lambda: pools() == ["blocked", "e2e", "second", "third"])
        b.stop()
        assert not any(os.path.ismount(p) for p in mnt.iterdir())
        t.ok("restart brings up every known pool; shutdown unmounts them all")
        app = subprocess.Popen([BIN, "--home", str(b.home), "start", "--relay", "none", "--no-discovery", "--exit-with-stdin"],
                               stdin=subprocess.PIPE, stdout=open(log, "a"), stderr=subprocess.STDOUT, env=b.env())
        b.proc = app
        until("app pools start", lambda: pools() == ["blocked", "e2e", "second", "third"])
        app.stdin.close()
        assert app.wait(30) == 0 and not folders()
        t.ok("puddle unmounts and stops when the app that runs it disappears")
    finally:
        b.stop()


def sign_in_key(t):
    """A lost response, hostile replies and unattended restarts, with no real console."""
    key = "puddle-key-" + os.urandom(32).hex()
    attempts = []
    mode = "error"

    class Console(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_error(403)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path != "/v1/link/key":
                self.send_error(403)
                return
            attempts.append((body["poll_secret"], body["key"] == key))
            if mode == "drop" and len(attempts) == 1:
                self.close_connection = True
                return
            reply = {"status": "linked", "machine_id": "1" * 32, "token": "2" * 64,
                     "org": {"org_id": "3" * 32, "passkeys": []}}
            if mode == "error":
                reply = {"error": key}
            elif mode == "echo":
                reply["machine_id"] = key
            elif mode == "redirect":
                self.send_response(307)
                self.send_header("Location", "/trap")
                self.end_headers()
                return
            self.send_response(404 if mode == "error" else 200)
            self.end_headers()
            self.wfile.write(json.dumps(reply).encode())

    with ThreadingHTTPServer(("127.0.0.1", 0), Console) as srv:
        url = f"http://127.0.0.1:{srv.server_port}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        a = t.node("server")
        path = a.dir / "key"
        path.write_text(key + "\n")
        for mode in ("error", "echo", "redirect"):
            r = a.run("up", "--service", url, "--key-file", str(path), "--json")
            assert r.returncode and key not in r.stdout + r.stderr
            assert not (a.home / "service.json").exists()
        assert len(attempts) == 3 and len(set(attempts)) == 1
        original = attempts[0]
        attempts.clear()
        mode = "drop"
        result = a.cli("up", "--service", url, "--key", key, "--json")
        assert json.loads(result)["linked"] and key not in result
        assert attempts == [original, original] and original[1]
        assert key not in (a.home / "service.json").read_text()
        path.unlink()
        assert json.loads(a.cli("up", "--key-file", str(path), "--json"))["linked"]
        assert not (a.home / "config.json").exists()
        t.ok("retry survives restart and a lost reply, no key in output or link state")

        b = t.node("container")
        for value in (key, "expired"):
            env = {**b.env(), "PUDDLE_KEY": value, "PUDDLE_SERVICE": url}
            b.proc = subprocess.Popen([BIN, "--home", str(b.home), "start", "--no-mount", "--relay", "none", "--no-discovery"],
                                      stdout=open(b.log, "a"), stderr=subprocess.STDOUT, env=env)
            until("container running", lambda: b.log.read_text().count("Press Ctrl-C") == (1 if value == key else 2))
            assert json.loads(b.cli("up", "--status", "--json"))["linked"]
            b.stop()
        assert len(attempts) == 3 and attempts[-1][0] != original[0] and attempts[-1][1]
        assert key not in b.log.read_text()
        t.ok("the container uses the key only on first start")

        manual = t.node("manual")
        manual.extra_env = {"PUDDLE_KEY": key, "PUDDLE_SERVICE": url}
        assert json.loads(manual.cli("up", "--json"))["linked"]
        assert len(attempts) == 4 and attempts[-1][1] and attempts[-1][0] != attempts[-2][0]
        t.ok("puddle up also accepts a sign-in key from its startup environment")

        c = t.node("existing").create()
        c.proc = subprocess.Popen([BIN, "--home", str(c.home), "start", "--no-mount", "--relay", "none", "--no-discovery"],
                                  stdout=open(c.log, "a"), stderr=subprocess.STDOUT,
                                  env={**c.env(), "PUDDLE_KEY": "expired", "PUDDLE_SERVICE": url})
        until("its pool runs", lambda: (c.status() or {}).get("role") == "admin")
        assert "could not sign in to the console" in c.log.read_text()
        srv.shutdown()
        t.ok("a refused key does not keep the pools that are here offline")


def join_at_start(t):
    """PUDDLE_JOIN: `puddle start` joins by itself, every start is given the same invites, a dead invite can be replaced."""
    a = t.node("alice").create().start()
    b = t.node("bob")

    def start(tickets, *select):
        b.stop()
        b.log.write_text("")
        env = {**b.env(), "PUDDLE_JOIN": tickets, "PUDDLE_NAME": "server"}
        b.proc = subprocess.Popen([BIN, "--home", str(b.home), *select, "start", "--no-mount", "--relay", "none", "--no-discovery"],
                                  stdout=open(b.log, "a"), stderr=subprocess.STDOUT, env=env)

    def waiting():
        return (b.status() or {}).get("waiting") or ""

    used = a.invite("storage")
    t.admit(a, t.node("carol"), "storage")
    t.node("dave").join(used).start().wait_role("storage")
    start("")
    until("an empty value is ignored", lambda: (b.home / "start.lock").exists())
    start(f"puddle2garbage {used}")
    until("the used-up invite is refused", lambda: "already been used" in waiting(), 45)
    assert "damaged or incomplete" in b.log.read_text()
    t.ok("a bad invite is reported and does not stop the next one")
    good = a.invite("storage")
    start(good)
    b.wait_role("storage")
    me = b.status()["id"]
    until("alice sees the name from PUDDLE_NAME", lambda: a.peer("server"))
    t.ok("a new invite replaces one that never worked")
    until("the join is saved", lambda: json.loads((b.home / "config.json").read_text())["joining"] is None)
    for tickets, select in [(good, []), (used, []), (good, ["--pool", POOL])]:
        start(tickets, *select)
        b.wait_role("storage")
        assert b.status()["id"] == me and "oining" not in b.log.read_text(), b.log.read_text()
    assert not (b.home / "pools").exists()
    t.ok("later starts with the same or a used invite change nothing")


def docker_entrypoint(t):
    """The container takes over the data of a run with another PUID. Runs the script with stand-ins for root's tools."""
    stubs = pathlib.Path(tempfile.mkdtemp(dir=TMP))
    ran = stubs / "ran"
    for name, body in {"id": "echo 0", "getent": "exit 0", "setpriv": "exit 0", "chown": f'echo "$@" >> "{ran}"',
                       "stat": 'case "$3" in /data) echo "$TOP";; *) [ -n "$DATA" ] && echo "$DATA";; esac'}.items():
        (stubs / name).write_text(f"#!/bin/sh\n{body}\n")
        (stubs / name).chmod(0o755)
    for puid, top, data, expect in [
        ("1000", "1000", "1000", []),
        ("1000", "1000", "", []),  # no data yet
        ("1001", "1001", "999", ["-R 1001:1000 /data/.puddle"]),
        ("1001", "999", "999", ["1001:1000 /data", "-R 1001:1000 /data/.puddle"]),
    ]:
        ran.write_text("")
        env = dict(os.environ, PATH=f"{stubs}:{os.environ['PATH']}", PUID=puid, PGID="1000", TOP=top, DATA=data)
        subprocess.run(["sh", str(ROOT / "docker/puddle"), "start"], env=env, check=True, timeout=30)
        assert ran.read_text().splitlines() == expect, (puid, top, data, ran.read_text())
    t.ok("data owned by another PUID is taken over, and left alone otherwise")


def linux_files(t):
    """What FUSE has to get right by itself, where macOS relies on its own file system client. Linux only."""
    a = t.node("alice")
    (a.work / "remote.txt").write_text("from alice")
    a.create().start()
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()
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
    assert gone(b.mnt / "moved.txt")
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
    (b.mnt / "many").mkdir()
    names = {f"file-{i:04}" for i in range(1500)}
    for n in names:
        (b.mnt / "many" / n).write_text(n)
    until("large folder", lambda: set(os.listdir(b.mnt / "many")) == names, 60)
    assert {e.name: e.stat().st_size for e in os.scandir(b.mnt / "many")} == dict.fromkeys(names, 9)
    out = subprocess.run(["ls", "-a", str(b.mnt / "many")], capture_output=True, text=True, check=True).stdout
    assert set(out.split()) == names | {".", ".."}
    (b.mnt / "many").rename(b.mnt / "renamed")
    (b.mnt / "many").mkdir()
    assert os.listdir(b.mnt / "many") == [] and len(os.listdir(b.mnt / "renamed")) == 1500
    assert shutil.disk_usage(b.mnt).free > 0
    t.ok("large folders list completely and can be renamed; free space is reported")
    (a.work / "slow.bin").write_bytes(os.urandom(8 * MB))
    until("slow.bin", lambda: (b.mnt / "slow.bin").exists(), 60)
    a.proc.send_signal(signal.SIGSTOP)
    try:
        cat = subprocess.Popen(["cat", str(b.mnt / "slow.bin")], stdout=subprocess.DEVNULL,
                               # Shells make background jobs ignore Ctrl-C, and cat would inherit that.
                               preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        time.sleep(1)
        assert cat.poll() is None, "read finished without its only source"
        cat.send_signal(signal.SIGINT)
        cat.wait(3)
    finally:
        a.proc.send_signal(signal.SIGCONT)
    t.ok("Ctrl-C ends a read that waits for the network")
    b.stop()
    assert b.proc.returncode == 0 and not os.path.ismount(b.mnt)
    t.ok("shutdown detaches the volume")


# ---- swarming, crashes and copies ----

def seed_both(*nodes, name, data):
    """Put the same bytes into several devices' work folders: one pool, one encrypted blob."""
    for n in nodes:
        (n.work / name).write_bytes(data)


def until_both_hold(*nodes, size):
    # The second to import finds the first one's version already there, and holds it as a copy.
    until("both have the file", lambda: all(
        (s := n.status()) and (s["shared"] == 1 or s["cached"] >= sealed(size)) for n in nodes), 90)


def swarming(t):
    """One big file is read from several members at once, and a seek fetches only what it needs."""
    a = t.node("alice").create().start()
    b = t.admit(a, t.node("bob"))
    big = os.urandom(300 * MB + 12345)
    seed_both(a, b, name="big.bin", data=big)
    until_both_hold(a, b, size=len(big))
    d = t.admit(a, t.node("dave", mount=True)).wait_mounted()
    until("two holders", lambda: sum(p["online"] and p["files"] > 0 for p in d.status()["peers"]) == 2, 60)
    until("big.bin", lambda: (d.mnt / "big.bin").exists(), 60)
    with open(d.mnt / "big.bin", "rb") as f:
        f.seek(200 * MB + 7)
        assert f.read(1000) == big[200 * MB + 7:200 * MB + 1007]
    time.sleep(1.5)  # status refreshes every second
    seek = sum(p["downloaded"] for p in d.status()["peers"])
    assert 0 < seek < 60 * MB, seek
    t.ok(f"a seek into a 300 MB file fetched only {seek / MB:.0f} MB")
    start = time.time()
    assert sha(d.mnt / "big.bin") == hashlib.sha256(big).hexdigest()
    dt = time.time() - start
    time.sleep(1.5)
    got = {p["name"]: p["downloaded"] for p in d.status()["peers"]}
    # Both take part in the first burst, of about 32 pieces. After it, a reader slower than the
    # network needs one piece at a time, and the faster device may well send all of those.
    assert got["alice"] > 4 * MB and got["bob"] > 4 * MB, got
    t.ok(f"one read swarmed {got['alice'] / MB:.0f} MB from alice + {got['bob'] / MB:.0f} MB from bob, {300 / dt:.0f} MB/s")


def publication_crash(t):
    """Fail the index rename after import, kill the writer, then recover from the last good index."""
    a = t.node("alice").create().start()
    index = a.home / "index.json"
    initial = until("initial index", index.read_bytes)
    path = a.work / "draft.txt"
    path.write_text("published")
    until("original published", lambda: index.read_bytes() != initial and (a.home / "work.json").is_file())
    backup = a.home / "last-good"
    index.rename(backup)
    index.mkdir()  # A file cannot be renamed over a directory, even as root.
    log_start = a.log.stat().st_size
    path.write_text("unpublished edit")
    (a.work / "new.txt").write_text("brand new")
    until("both imports recorded", lambda: "new.txt" in json.loads((a.home / "work.json").read_bytes())
          and len(json.loads(a.cli("history", path.name, "--json"))["versions"]) == 2)
    until("index publication failed", lambda: b"announcing:" in a.log.read_bytes()[log_start:])
    a.refusal("restore", path.name, contains="being edited")
    a.stop(signal.SIGKILL)
    index.rmdir()
    backup.rename(index)
    assert path.read_text() == "unpublished edit"
    a.start()
    until("alice replays the failed publication",
          lambda: len(json.loads(a.cli("history", path.name, "--json"))["versions"]) == 2)
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()
    until("bob gets both recovered files", lambda: (b.mnt / path.name).read_text() == "unpublished edit"
          and (b.mnt / "new.txt").read_text() == "brand new")
    assert listing(b.mnt) == {"draft.txt", "new.txt"}
    versions = json.loads(b.cli("history", path.name, "--json"))["versions"]
    assert len(versions) == 2 and sum(bool(v.get("current")) for v in versions) == 1
    t.ok("failed publication and abrupt restart preserve the old version and both pending edits")


def crashing(t):
    """A member killed mid-read is replaced by the others; it remounts and shares again."""
    a = t.node("alice").create().start()
    b = t.admit(a, t.node("bob"))
    big = os.urandom(400 * MB)
    seed_both(a, b, name="big.bin", data=big)
    until_both_hold(a, b, size=len(big))
    b.stop()
    b.mount = True
    b.start().wait_mounted()
    d = t.admit(a, t.node("dave", mount=True)).wait_mounted()
    until("two holders", lambda: sum(p["online"] and p["files"] > 0 for p in d.status()["peers"]) == 2, 60)
    until("big.bin", lambda: (d.mnt / "big.bin").exists(), 60)
    h, start = hashlib.sha256(), time.time()
    with open(d.mnt / "big.bin", "rb") as f:
        h.update(f.read(20 * MB))
        b.stop(signal.SIGKILL)
        last, pause = time.time(), 0
        while x := f.read(MB):
            h.update(x)
            now = time.time()
            last, pause = now, max(pause, now - last)
    dt = time.time() - start
    assert h.digest() == hashlib.sha256(big).digest()
    time.sleep(1.5)
    got = {p["name"]: p["downloaded"] for p in d.status()["peers"]}
    assert 0 < got["bob"] < 380 * MB, got
    assert dt < 40 * SLOW, f"{dt:.1f}s in total, longest pause {pause:.1f}s"
    t.ok(f"killing bob mid-read (after {got['bob'] / MB:.0f} MB from bob) did not break the read: {dt:.1f}s in total, longest pause {pause:.1f}s")
    b.start()
    until("bob remounts over the dead mount", lambda: (b.mnt / "big.bin").stat().st_size == len(big), 60)
    (b.work / "after.txt").write_text("back again")
    until("bob is heard again", lambda: (d.mnt / "after.txt").read_text() == "back again", 60)
    t.ok("a crashed member restarts, replaces its dead mount and shares again")


def replicating(t):
    """A file outlives its only copy's owner, because another member copied it."""
    a = t.node("alice", flags=[])
    (a.work / "precious.txt").write_text("only alice had this")
    a.create().start()
    d = t.node("dave", mount=True)
    d.join(a.invite("admin")).start().wait_role("admin").wait_mounted()
    until("precious visible", lambda: (d.mnt / "precious.txt").exists())
    c = t.node("carol", flags=[])
    c.join(d.invite()).start().wait_role()  # invited by another admin, not the creator
    until("carol replicates", lambda: "replicated" in (c.dir / "log").read_text(), 60)
    time.sleep(3)
    d.hears("alice")
    a.stop(signal.SIGKILL)
    d.loses("alice")
    assert (d.mnt / "precious.txt").read_text() == "only alice had this"
    assert d.status()["peers"] and next(p for p in d.status()["peers"] if p["name"] == "alice")["downloaded"] == 0
    t.ok("a file outlives its owner going offline, and any admin can invite")


def phone(t):
    """A phone can supply a file, but the pool must never depend on its copy."""
    def both_macs(prefix, binary):
        a = t.node(prefix + "alice", flags=[], mount=True)
        b = t.node(prefix + "bob", flags=[], mount=True)
        a.binary = b.binary = binary
        a.create().start().wait_mounted()
        data = {"photo": os.urandom(2 * MB), "note": b"from alice"}
        for path, contents in data.items():
            (a.mnt / path).write_bytes(contents)
        p = t.admit(a, t.node(prefix + "phone", flags=["--transient"]))
        until("phone knows both files", lambda: p.status()["files"] == len(data))
        assert p.status()["availability"] == "unstable" and p.status()["replicas"] == 2
        p.cli("keep", ".")
        until("phone has both files", lambda: json.loads(p.cli("keep", "--json"))[0]["complete"])
        a.hears(p.name)
        # Let a heartbeat pass before admitting Bob. Even an old Bob must see
        # just one copy and replicate, without a read through either mount.
        time.sleep(11)
        # A phone still offers its files when all holders predate stable announcements.
        if binary == BIN:
            assert a.peer(p.name)["files"] == 0
        assert a.status()["only_here"] == len(data)
        t.admit(a, b).wait_mounted().hears(p.name)
        total = sum(sealed(len(v)) for v in data.values())
        until("second Mac has every byte", lambda: b.status()["cached"] == total, 60)
        until("both copies announced", lambda: a.peer(b.name)["files"] == len(data))
        p.stop(signal.SIGKILL)
        for mac in (a, b):
            assert mac.status()["replicas"] == 2
            for path, contents in data.items():
                assert (mac.mnt / path).read_bytes() == contents
        t.ok(prefix + "Macs both hold every file before the phone is killed")
        return a, b, p, data

    a, b, p, data = both_macs("", BIN)
    # Pause automatic copying just long enough to share an index without
    # racing a download on the loopback interface.
    for mac in (a, b):
        mac.cli("set", "--cache", "0")
        until("no space for background copies", lambda: mac.status()["cache_limit"] == 0)
    p.start().hears(a.name)
    data["new"] = os.urandom(SEGMENT + 13)
    (p.work / "new").write_bytes(data["new"])
    until("both Macs see the new file", lambda: a.status()["files"] == b.status()["files"] == len(data))
    until("only on the phone", lambda: p.status()["only_here"] == 1)
    p.stop()
    for mac in (a, b):
        mac.loses(p.name)
        until("unavailable", lambda: mac.status()["unavailable"] == 1)
        assert (mac.mnt / "new").stat().st_size == len(data["new"])
        mac.cli("set", "--cache", "default")
    p.start().hears(a.name)
    until("both Macs copied from the returning phone",
          lambda: all(mac.peer(p.name)["files"] == 0 and mac.status()["unavailable"] == 0
                      and mac.peer(other.name)["files"] == len(data) for mac, other in [(a, b), (b, a)]), 75)
    until("phone sees a backup", lambda: p.status()["only_here"] == 0)
    t.ok("the file stays listed but unavailable until the phone returns, then both Macs copy it")

    # Two phones so neither possible ordering of device ids can hide a bug
    # in the tie-break for the last two copies.
    q = t.admit(a, t.node("second-phone", flags=["--transient"]))
    until("second phone knows every file", lambda: q.status()["files"] == len(data))
    q.cli("keep", ".")
    until("second phone has every file", lambda: json.loads(q.cli("keep", "--json"))[0]["complete"])
    a.stop()
    b.loses(a.name)
    b.hears(p.name).hears(q.name)
    b.cli("set", "--cache", "1M")
    until("cache limit below the photo", lambda: b.status()["cache_limit"] == MB)
    # The photo has been idle for over a minute across the two offline waits.
    time.sleep(7)
    assert b.status()["cached"] == sum(sealed(len(v)) for v in data.values())
    p.stop()
    q.stop()
    for path, contents in data.items():
        assert (b.mnt / path).read_bytes() == contents
    b.stop()
    t.ok("the last online Mac keeps its copies over the limit with two phones online")

    if os.environ.get("PUDDLE_PREVIOUS"):
        both_macs("previous-", str(TMP / "bin/previous"))


def storage_policy(t):
    """An unstable writer hands off to stable computers under both pool policies."""
    laptop = t.node("laptop", flags=[]).create().start().wait_role("admin")
    assert laptop.status()["mode"] == "replicate" and laptop.status()["replicas"] == 2
    laptop.refusal("set", "--mode", "extend", contains="acknowledge-risk")
    laptop.cli("set", "--availability", "unstable")
    until("writer is unstable", lambda: laptop.status()["availability"] == "unstable")
    data = os.urandom(MB)
    (laptop.work / "upload").write_bytes(data)
    until("the laptop alone has the upload", lambda: laptop.status()["only_here"] == 1)
    nas = t.admit(laptop, t.node("nas", flags=[]))
    until("one stable copy", lambda: nas.status()["cached"] == sealed(len(data))
          and laptop.status()["copies"]["short_bytes"] == sealed(len(data)), 60)
    def upload_state():
        return json.loads(laptop.cli("info", "upload", "--json"))["state"]
    assert upload_state() == "short"
    assert json.loads(laptop.cli("info", "", "--json"))["stored"] == 0
    nas.refusal("set", "--mode", "extend", "--acknowledge-risk", contains="only an admin")
    laptop.cli("set", "--replicas", "1", "--acknowledge-risk")
    until("one stable copy is enough", lambda: nas.status()["mode"] == "replicate"
          and nas.status()["copies"]["short_items"] == 0 and nas.status()["replicas"] == 1)
    assert "Every file meets the stable copy target" in nas.cli("status")
    assert upload_state() == "stored"
    laptop.cli("set", "--mode", "replicate", "--replicas", "2")
    until("the laptop still does not count", lambda: nas.status()["mode"] == "replicate"
          and nas.status()["copies"]["short_items"] == 1)
    backup = t.admit(laptop, t.node("backup", flags=[]), "reader")
    until("second stable copy", lambda: backup.status()["cached"] == sealed(len(data))
          and laptop.status()["copies"]["short_bytes"] == 0, 60)
    assert upload_state() == "stored"
    laptop.stop()
    for device in (nas, backup):
        assert json.loads(device.cli("verify", "--json"))["verified"] == 1
    t.ok("both stable computers retain the file after the unstable laptop disconnects")

    laptop.start()
    nas.hears("laptop")
    laptop.cli("set", "--mode", "extend", "--acknowledge-risk")
    until("every device knows that the pool extends", lambda: all(d.status()["mode"] == "extend" for d in (nas, backup)))
    more = os.urandom(MB)
    (laptop.work / "stays").write_bytes(more)
    until("the others know the file", lambda: all(d.status()["files"] == 2 for d in (nas, backup)))
    # Longer than it took to copy the upload above.
    time.sleep(12)
    assert nas.status()["cached"] == backup.status()["cached"] == sealed(len(data))
    assert laptop.status()["only_here"] == 1 and laptop.status()["copies"]["short_bytes"] == 0
    t.ok("with Extend a file stays on the device where it was added")
    laptop.cli("set", "--replicas", "1", "--acknowledge-risk")
    until("one device copies it", lambda: nas.status()["cached"] + backup.status()["cached"] == 2 * sealed(len(data)) + sealed(len(more))
          or nas.status()["cached"] + backup.status()["cached"] == sealed(len(data)) + sealed(len(more)), 60)
    until("no more is missing", lambda: laptop.status()["copies"]["short_bytes"] == 0 and laptop.status()["only_here"] == 0, 60)
    t.ok("and is copied once the pool asks for a copy again")


def offloading(t):
    """Two unstable computers offload only once both stable devices have their files."""
    a = t.node("alice", flags=[])
    b = t.node("bob", flags=[])
    # Recent mode is tested with a short idle time, and a disk with room: only the limit applies.
    b.extra_env.update({"PUDDLE_TEST_RECENT_SECS": "2", "PUDDLE_TEST_VOLUME": f"{1 << 40},{1 << 39}"})
    data = {"photo": os.urandom(2 * MB), "kept": os.urandom(MB)}
    for path, contents in data.items():
        (a.work / path).write_bytes(contents)
    a.create().start()
    t.admit(a, b)
    total = sum(sealed(len(v)) for v in data.values())
    until("both devices hold every file", lambda: b.status()["cached"] == total and b.status()["files"] == 2, 60)
    a.cli("keep", "kept")
    # One stable computer alone cannot satisfy the two-copy target.
    c = t.admit(a, t.node("carol", flags=[]))
    c.cli("keep", ".")
    until("carol holds every file", lambda: c.status()["cached"] == total, 60)
    # At the same moment, so each could take the other's copy for a safe one.
    for n in (a, b):
        n.cli("set", "--offload", "on")
    on = time.time()
    until("both unstable", lambda: all(n.status()["availability"] == "unstable"
                                          and n.status()["replicas"] == 2 for n in (a, b)))
    # Long enough for a file to settle, and for each to stop waiting for the other.
    while time.time() - on < 95:
        assert a.status()["cached"] == b.status()["cached"] == total, (a.status(), b.status())
        time.sleep(1)
    t.ok("one stable copy is insufficient to release either unstable copy")

    server = t.admit(a, t.node("server", flags=[]), "storage")
    server.refusal("set", "--availability", "unstable", contains="storage device")
    server.refusal("set", "--offload", "on", contains="storage device")
    server.refusal("set", "--offload", "recent", contains="storage device")
    server.refusal("set", "--cache-days", "7", contains="storage device")
    server.refusal("set", "--mount", "on", contains="storage device")
    until("the server holds every file", lambda: server.status()["cached"] == total, 60)
    until("alice keeps only the marked file", lambda: a.status()["cached"] == sealed(len(data["kept"])), 60)
    until("bob keeps nothing", lambda: b.status()["cached"] == 0, 60)
    assert a.status()["files"] == b.status()["files"] == 2 and a.status()["only_here"] == 0
    t.ok("both free their space once a stable computer and a storage device have the files")

    # Withdraw Carol's copies explicitly. If she just went offline, placement would
    # reserve them for 15 minutes while the server still has an online copy.
    c.cli("set", "--availability", "unstable")
    until("Carol no longer counts", lambda: a.peer("carol")["stable"] is False)
    b.cli("keep", "photo")
    until("photo is back", lambda: b.status()["cached"] == sealed(len(data["photo"])))
    assert json.loads(b.cli("verify", "--json"))["verified"] == 1
    a.cli("set", "--availability", "stable")
    until("alice copies files again", lambda: json.loads(a.cli("verify", "--json"))["verified"] == 2, 60)
    t.ok("a file downloads again, and turning the setting off brings the copies back")

    if not knows("PUDDLE_TEST_RECENT_SECS"):
        raise Skip("recent mode needs a debug build, or it would wait a minute for each file")
    # Recent mode on bob. Without a limit nothing leaves; with one, the least recently used goes.
    b.refusal("set", "--cache-days", "2", contains="90")
    b.cli("set", "--offload", "recent", "--cache-days", "30")
    assert json.loads(b.cli("set", "--json"))["cache_days"] == 30
    until("cache time applies", lambda: b.status()["cache_days"] == 30)
    b.cli("set", "--cache-days", "0")
    until("expiry disabled", lambda: b.status()["cache_days"] == 0)
    b.cli("keep", "kept")  # downloads it now, and marks it
    until("kept is on bob", lambda: all(row["complete"] for row in json.loads(b.cli("keep", "--json"))), 60)
    b.cli("keep", "--stop", "photo")
    b.cli("keep", "--stop", "kept")
    time.sleep(3)
    assert b.status()["recent"] and not b.status()["cache_limited"], b.status()
    assert b.status()["cached"] == total, b.status()
    t.ok("recent mode without a cache limit keeps every file it has")
    b.cli("set", "--cache", "2M")
    until("the least recently used copy goes", lambda: b.status()["cached"] == sealed(len(data["kept"])), 30)
    assert b.status()["cache_limited"] and b.status()["cache_limit"] == 2 * MB, b.status()
    t.ok("with a limit, recent mode removes the least recently used file and keeps the recent one")
    b.cli("set", "--cache", "default")
    until("no limit again", lambda: not b.status()["cache_limited"], 10)
    assert "cache no limit" in b.cli("set"), b.cli("set")
    t.ok("set --cache default removes the saved limit")


def replicating_many(t):
    """Many small files copy in parallel; one big file must not block them, and a small cache is kept."""
    a = t.node("alice")
    sizes = []
    for i in range(12):
        data = os.urandom(MB)
        (a.work / f"photo-{i}.jpg").write_bytes(data)
        sizes.append(len(data))
    for i in range(300):
        data = f"small file {i}\n".encode()
        (a.work / f"small-{i:03}.txt").write_bytes(data)
        sizes.append(len(data))
    big = os.urandom(40 * MB)
    (a.work / "big.bin").write_bytes(big)
    sizes.append(len(big))
    total = sum(sealed(s) for s in sizes)
    a.create().start()
    # An index entry can precede the completed-blob inventory used for replication.
    # Use one status sample and require all the encrypted bytes before inviting peers.
    # The chunk list of the big file may still be missing, since its size is not known here.
    def complete_inventory():
        s = a.status()
        return s and s["files"] == 313 and s["unindexed"] == 0 and s["only_here_bytes"] >= total
    until(f"alice indexed all 313 files and holds at least {total} bytes", complete_inventory, 90)
    a.cli("set", "--mode", "replicate", "--replicas", "3")
    c = t.node("carol", flags=[])
    small = t.node("small", flags=["--cache", "5M"])
    start = time.time()
    for n in (c, small):
        n.join(a.invite()).start().wait_role()
    def same():
        held = c.status()["cached"]
        return held > total and held == a.status()["cached"] and held
    expected = until("carol holds everything", same, 90)
    t.ok(f"carol copied 313 files ({sum(sizes) / MB:.1f} MB, {expected / MB:.1f} MB encrypted) in {time.time() - start:.1f}s")
    until("small fills its cache", lambda: small.status()["cached"] > 4 * MB, 60)
    for _ in range(10):
        assert small.status()["cached"] <= 5 * MB, small.status()
        time.sleep(0.5)
    t.ok("copies stay within a small cache limit")


def keeping(t):
    """An unstable reader can keep a folder larger than its cache."""
    a = t.node("alice")
    (a.work / "docs").mkdir()
    data = os.urandom(2 * MB)
    (a.work / "docs/one").write_bytes(data)
    (a.work / "other").write_text("outside")
    a.create().start()
    b = t.admit(a, t.node("bob", flags=["--cache", "1M"], mount=True), "reader").wait_mounted()
    b.cli("set", "--availability", "unstable")
    # Two stable holders allow the reader to release unmarked copies.
    c = t.admit(a, t.node("carol", flags=[]))

    def marks():
        return json.loads(b.cli("keep", "--json"))

    def here(path):
        return json.loads(b.cli("info", path, "--json"))["devices"][0]["holds"] == "full"

    until("the folder appears", lambda: (b.mnt / "docs/one").exists())
    b.cli("keep", str(b.mnt / "docs"))
    until("the folder arrives", lambda: marks()[0]["complete"])
    assert json.loads(b.cli("info", "docs/one", "--json"))["inherited"]
    assert json.loads(a.cli("keep", "--json")) == []
    b.cli("keep", ".")
    assert json.loads(b.cli("info", ".", "--json"))["kept"]
    until("the whole pool arrives", lambda: here("other"))
    b.cli("keep", "--stop", ".")
    b.stop()
    b.start().wait_mounted()
    assert marks()[0]["path"] == "docs" and here("other")
    (a.work / "docs/two").write_bytes(os.urandom(2 * MB))
    until("a new file arrives after restart", lambda: marks()[0]["here"] == 2)
    until("carol has all three", lambda: c.status()["cached"] == 2 * sealed(len(data)) + sealed(7), 60)
    until("only the unmarked file is evicted", lambda: not here("other"), 110)
    assert marks()[0]["complete"]
    t.ok("the mark survives restart, covers a new file and protects both from eviction")
    a.stop()
    c.stop()
    assert (b.mnt / "docs/one").read_bytes() == data
    t.ok("the folder reads with both other devices stopped")
    a.start()
    c.start()
    b.hears("alice").hears("carol")
    b.cli("keep", "--stop", "docs")
    assert not marks()
    # Reading one restarted its grace period, but two is already idle.
    until("unmarked copy is evicted", lambda: not here("docs/two"), 60)
    t.ok("removing the mark allows eviction")


def offline_files(t):
    """Files stay listed while their only holder is offline, and read again when it returns."""
    a = t.node("alice")
    (a.work / "docs").mkdir(parents=True)
    (a.work / "note.txt").write_text("alice's note")
    (a.work / "docs/deep.txt").write_text("deep down")
    a.create().start()
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()
    until("both files listed", lambda: listing(b.mnt) == {"docs/", "docs/deep.txt", "note.txt"})
    until("only alice has them", lambda: a.status()["only_here"] == 2)
    assert a.status()["only_here_bytes"] == sealed(len("alice's note")) + sealed(len("deep down"))
    assert "2 files have no backup online" in a.cli("status")
    assert a.status()["used_bytes"] == a.status()["only_here_bytes"]
    t.ok("status counts two files needing backup and includes their encrypted bytes in space used")
    start = time.time()
    b.hears("alice")
    a.stop()
    b.loses("alice")
    until("bob counts two unavailable", lambda: b.status()["unavailable"] == 2)
    assert "2 files currently unavailable to this device" in b.cli("status")
    assert listing(b.mnt) == {"docs/", "docs/deep.txt", "note.txt"} and os.listdir(b.mnt / "docs") == ["deep.txt"]
    read = time.time()
    try:
        (b.mnt / "note.txt").read_text()
    except OSError:
        pass
    else:
        raise AssertionError("read an unavailable file")
    assert time.time() - read < 10, time.time() - read
    t.ok(f"files stay listed while alice is offline ({read - start:.0f}s); reading one fails fast")
    a.start()
    back = time.time()
    until("nothing unavailable", lambda: b.status()["unavailable"] == 0)
    # Carol copies before bob reads: a read would leave bob holding copies too.
    assert a.status()["only_here"] == 2
    c = t.node("carol", flags=[])
    c.join(a.invite()).start().wait_role()
    until("carol copies alice's files", lambda: a.status()["only_here"] == 0, 60)
    t.ok(f"after carol copies them, nothing is only on alice ({time.time() - back:.0f}s after alice returned)")
    until("file readable again", lambda: (b.mnt / "note.txt").read_text() == "alice's note", 30)
    assert (b.mnt / "docs/deep.txt").read_text() == "deep down"
    t.ok("files read again once alice is back")


def offline_partial(t):
    """A partly copied file stays readable where it was copied while its holder is offline."""
    a = t.node("alice")
    big = os.urandom(200 * MB)  # big enough that read-ahead never reaches the end
    (a.work / "big.bin").write_bytes(big)
    a.create().start()
    b = t.admit(a, t.node("bob", mount=True)).wait_mounted()
    until("big.bin listed", lambda: (b.mnt / "big.bin").exists(), 60)
    # Verify counts blobs, and a file this size is a list and at least 50 chunks.
    until("verify sees the uncached chunks", lambda: json.loads(b.cli("verify", "--json"))["uncached"] >= 50)
    with open(b.mnt / "big.bin", "rb") as f:
        assert f.read(MB) == big[:MB]
    time.sleep(2)  # read-ahead fetches a few more pieces after the first read
    b.hears("alice")
    a.stop()
    b.loses("alice")
    until("big.bin unavailable", lambda: b.status()["unavailable"] == 1)
    with open(b.mnt / "big.bin", "rb") as f:
        assert f.read(MB) == big[:MB]
        start = time.time()
        f.seek(150 * MB)
        try:
            f.read(MB)
        except OSError:
            pass
        else:
            raise AssertionError("read a part that was never copied")
        assert time.time() - start < 10
    report = json.loads(b.cli("verify", "--json"))
    # What was copied is intact, and most of the last 50 MB, at least 10 chunks, never came.
    assert report["ok"] and report["verified"] >= 1 and report["missing"] == 0 and report["uncached"] >= 10, report
    t.ok("the part copied before alice left still reads; the rest fails fast")


def settings(t):
    """`puddle set` reaches a running pool without a restart, survives a restart, and keeps recent copies."""
    a = t.node("alice")
    (a.work / "keep.bin").write_bytes(os.urandom(3 * MB))
    a.create().start()
    b = t.admit(a, t.node("bob", flags=[]))  # bob takes no flags, so only settings.json decides
    copy = sealed(3 * MB)
    until("bob copies keep.bin", lambda: b.status()["cached"] == copy, 60)
    out = b.cli("--pool", "e2e", "set", "--cache", "7M", "--availability", "unstable")
    assert "cache 7.0 MB" in out, out
    until("new settings in status", lambda: b.status()["cache_limit"] == 7 * MB
          and b.status()["availability"] == "unstable" and b.status()["replicas"] == 2, 10)
    t.ok("the cache and availability settings reach the running pool without a restart")
    b.cli("--pool", "e2e", "set", "--cache", "1M")  # below the size of the copy
    until("lowered cache in status", lambda: b.status()["cache_limit"] == MB, 10)
    for _ in range(10):  # several eviction passes
        assert b.status()["cached"] == copy, b.status()
        time.sleep(0.5)
    t.ok("lowering the cache keeps a copy that was used moments ago")
    b.stop()
    b.start()
    s = b.status()
    assert s["cache_limit"] == MB and s["availability"] == "unstable" and s["replicas"] == 2, s
    shown = b.cli("--pool", "e2e", "set")
    assert "cache 1.0 MB" in shown and "kept for 90 days" in shown, shown
    t.ok("saved settings survive a restart")

    assert a.status()["history_days"] == 90 and s["history_days"] == 90
    b.hears("alice")
    b.refusal("set", "--history", "7", "--cache", "3M", contains="only an admin")
    assert "cache 1.0 MB" in b.cli("set"), "a refused change was saved in part"
    a.refusal("set", "--history", "0", contains="1 to 3650")
    a.cli("set", "--history", "7")
    until("the history setting reaches bob", lambda: b.status()["history_days"] == 7)
    assert "kept for 7 days on every device (set by an admin)" in b.cli("set")
    a.cli("set", "--history", "forever")
    until("forever reaches bob", lambda: b.status()["history_days"] is None)
    b.refusal("set", "--copies", "2", "--cache", "3M", contains="only an admin")
    assert b.status()["cache_limit"] == MB
    a.cli("set", "--mode", "replicate", "--replicas", "3")
    until("copy target reaches bob", lambda: b.status()["copies"]["target"] == 3)
    assert json.loads(b.cli("set", "--json"))["copies"] == 3
    assert "1 file below the stable copy target" in b.cli("status")
    a.refusal("set", "--copies", "default", contains="acknowledge-risk")
    a.cli("set", "--copies", "default", "--acknowledge-risk")
    until("default copy behavior returns", lambda: b.status()["copies"]["target"] == 2)
    a.stop()
    a.start()
    assert a.status()["history_days"] is None
    t.ok("an admin changes and clears pool-wide history and copy settings; an editor cannot")


# ---- macOS volume ----

Attr = namedtuple("Attr", "id parent dir mode uid gid size used secs nanos")


def wire_str(s):
    b = s.encode()
    return struct.pack(">I", len(b)) + b


class Reader:
    """Decodes a reply: big endian, as macos/Volume/Wire.swift encodes it."""

    def __init__(self, data):
        self.data, self.at = data, 0

    def get(self, fmt):
        fmt = ">" + fmt
        values = struct.unpack_from(fmt, self.data, self.at)
        self.at += struct.calcsize(fmt)
        return values

    def bytes(self):
        (n,) = self.get("I")
        out = self.data[self.at:self.at + n]
        assert len(out) == n, "short reply"
        self.at += n
        return out

    def str(self):
        return self.bytes().decode()

    def attr(self):
        a = Attr(*self.get("QQBIIIQQqI"))
        return a._replace(dir=a.dir == 1)


class Volume:
    """A plain client of the volume protocol: what the FSKit extension asks of puddle, without the
    extension. Pushes can arrive between replies, so they are kept for wait_push."""

    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(60 * SLOW)
        self.sock.connect(path)
        self.tag, self.buf, self.pushes = 0, b"", []

    def close(self):
        self.sock.close()

    def _take(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise AssertionError("puddle closed the volume connection")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _frame(self):
        """The next frame: a reply's body, or None after a push, which is kept in self.pushes."""
        body = self._take(struct.unpack(">I", self._take(4))[0])
        if struct.unpack_from(">Q", body)[0] == 0:
            self.pushes.append(struct.unpack_from(">BQ", body, 8))
            return None
        return body

    def call(self, op, payload=b""):
        """One request. Returns (errno, reply after the errno), which is empty unless errno is 0."""
        self.tag += 1
        body = struct.pack(">QB", self.tag, op) + payload
        self.sock.sendall(struct.pack(">I", len(body)) + body)
        while (frame := self._frame()) is None:
            pass
        tag, err = struct.unpack_from(">QI", frame)
        assert tag == self.tag, f"reply {tag} to request {self.tag}"
        return err, frame[12:]

    def wait_push(self, kind, id):
        """Read until a push of this kind for this id arrives. Clear self.pushes first to ignore older ones."""
        while (kind, id) not in self.pushes:
            assert self._frame() is None, "a reply arrived while waiting for a push"

    def hello(self):
        err, body = self.call(1, struct.pack(">I", 2))
        assert err == 0, f"hello: errno {err}"
        r = Reader(body)
        version, = r.get("I")
        return version, r.str(), r.attr()

    def lookup(self, dir, name):
        err, body = self.call(2, struct.pack(">Q", dir) + wire_str(name))
        return err, (Reader(body).attr() if err == 0 else None)

    def list(self, dir):
        names, after = {}, 0
        while True:
            err, body = self.call(13, struct.pack(">QQ", dir, after))
            assert err == 0, f"list: errno {err}"
            r = Reader(body)
            more, = r.get("B")
            count, = r.get("I")
            for _ in range(count):
                name, attr = r.str(), r.attr()
                names[name] = attr
                after = attr.id
            if not more:
                return names

    def read(self, id):
        """(errno, contents), read in pieces the way the extension asks for them."""
        out, at = b"", 0
        while True:
            err, body = self.call(10, struct.pack(">QQI", id, at, 1 << 20))
            if err:
                return err, None
            data = Reader(body)
            data.attr()
            part = data.bytes()
            if not part:
                return 0, out
            out += part
            at += len(part)


def mac_volume(t):
    """A mounted pool's volume answers on a private socket, with no mount, and a change from another
    device reaches a client of that socket. Only this user can connect, and nothing listens on TCP."""
    check = t.dir / "check"
    # The socket path must stay under 104 bytes, so keep this folder short.
    sockdir = pathlib.Path(tempfile.mkdtemp(dir="/private/tmp"))
    try:
        a = t.node("alice", mount=True)
        a.extra_env = {"PUDDLE_TEST_NO_ATTACH": "1", "PUDDLE_SOCKET_DIR": str(sockdir)}
        a.create().start()
        socks = until("alice serves her volume", lambda: sorted(sockdir.glob("*.sock")), 60)
        until("mount reported", lambda: a.status()["mount"])
        a.refusal("path", POOL, contains="no longer active")
        assert len(socks) == 1, socks
        sock = socks[0]
        assert stat.S_IMODE(os.stat(sock).st_mode) == 0o600, oct(os.stat(sock).st_mode)
        ports = subprocess.run(["lsof", "-nP", "-a", "-p", str(a.proc.pid), "-iTCP", "-sTCP:LISTEN"], capture_output=True, text=True)
        assert ports.returncode == 1 and not ports.stdout, f"open to every program on this Mac: {ports.stdout}{ports.stderr}"
        t.ok("the socket is private to this user, and nothing listens on TCP")

        sources = [ROOT / p for p in ["macos/Volume/Wire.swift", "macos/Volume/Client.swift", "macos/Volume/check/main.swift"]]
        r = subprocess.run(["xcrun", "swiftc", "-swift-version", "5", "-target", f"{os.uname().machine}-apple-macos27.0",
                            *map(str, sources), "-o", str(check)], capture_output=True, text=True, timeout=600)
        assert r.returncode == 0, f"building the check failed:\n{r.stdout}{r.stderr}"
        for _ in range(2):
            r = subprocess.run([str(check), str(sock)], capture_output=True, text=True, timeout=300 * SLOW)
            assert r.returncode == 0, f"puddle-check failed (exit {r.returncode}):\n{r.stdout}{r.stderr}"
        t.ok("puddle-check passes twice against the socket")

        b = t.admit(a, t.node("bob", flags=[]))  # no mount: bob's work folder is the only way in
        v = Volume(str(sock))
        try:
            version, name, root = v.hello()
            assert version == 2 and root.id == 1 and root.dir, (version, root)
            assert "from-bob.txt" not in v.list(1), "the file was there before bob added it"
            v.pushes.clear()  # the root has been looked in; only changes after this count

            data = os.urandom(300_000)
            (b.work / "from-bob.txt").write_bytes(data)
            v.wait_push(1, 1)  # kind 1 (changed), for the root folder

            def found():
                err, attr = v.lookup(1, "from-bob.txt")
                assert err in (0, errno.ENOENT), f"lookup: errno {err}"
                return attr if err == 0 else None

            attr = until("LOOKUP finds bob's file", found, 60)
            assert not attr.dir and attr.size == len(data), attr

            def read_back():
                err, got = v.read(attr.id)
                return None if err else (got,)

            (got,) = until("the volume reads bob's file", read_back, 120)
            assert got == data, "read: contents differ from what bob wrote"
            t.ok("a file bob adds is found by LOOKUP, reads back, and changes the root for the client")

            def named(name, size=None):
                err, found = v.lookup(1, name)
                assert err in (0, errno.ENOENT), f"lookup: errno {err}"
                return found if err == 0 and size in (None, found.size) else None

            # A program has a file open when bob changes it, and writes to it after that.
            old, new = os.urandom(90_000), os.urandom(70_000)
            (b.work / "open.bin").write_bytes(old)
            opened = until("alice has the file to open", lambda: named("open.bin", len(old)), 60)
            assert v.call(8, struct.pack(">Q", opened.id))[0] == 0, "open"
            until("alice reads the open file", lambda: v.read(opened.id) == (0, old), 120)
            (b.work / "open.bin").write_bytes(new)
            shown = until("alice's folder shows bob's change", lambda: named("open.bin", len(new)), 60)
            assert shown.id != opened.id, "the name still leads to the file as it was opened"
            assert v.read(opened.id) == (0, old), "the open file changed under its reader"
            err, _ = v.call(11, struct.pack(">QQI", opened.id, 0, 5) + b"alice")
            assert err == 0, f"write: errno {err}"
            assert v.call(9, struct.pack(">Q", opened.id))[0] == 0, "close"

            def both():
                names = [n for n in v.list(1) if n.startswith("open")]
                return len(names) == 2 and sorted(v.read(named(n).id)[1] for n in names) == sorted([new, b"alice" + old[5:]])

            until("alice keeps both versions", both, 90)
            until("bob has both versions", lambda: b.status()["conflicts"] == 1, 60)
            t.ok("a write to a file that was open when bob changed it is kept beside his change")

            # A Mac program may write an accented letter in another way than the pool does.
            accent = unicodedata.normalize("NFC", "caf\u00e9.txt")
            (b.work / accent).write_text("accent")
            composed = until("alice has the accented name", lambda: named(accent), 60)
            other = named(unicodedata.normalize("NFD", accent))
            assert other and other.id == composed.id, "the other way of writing the name is another file"
            t.ok("a name is found under either way of writing its accent")
            until("both have shared everything", lambda: a.status()["unindexed"] == b.status()["unindexed"] == 0)
            shared, files = a.status()["shared"], b.status()["files"]

            for name, target in (("in", "from-bob.txt"), ("sub", ".")):
                err, _ = v.call(16, struct.pack(">Q", 1) + wire_str(name) + wire_str(target))
                assert err == 0, f"symlink: errno {err}"
            # The status is written once a second, so alice's may be from before she had the links.
            until("alice shares the links", lambda: a.status()["shared"] == shared + 2)
            until("bob has the links", lambda: b.status()["files"] == files + 2 and a.status()["only_here"] == 0, 60)
            b.stop()
            out = subprocess.run([BIN, "--home", str(b.home), "leave", "--force"], capture_output=True, text=True, env=b.env(), timeout=60)
            assert out.returncode == 0, out.stderr
            saved = next(p.parent for p in b.dir.rglob("in") if p.is_symlink())
            assert os.readlink(saved / "in") == "from-bob.txt" and (saved / "in").read_bytes() == data and os.readlink(saved / "sub") == "."
            t.ok("symbolic links arrive, and are saved as links when a device leaves")

            # A program saves by renaming a new file over the old one, and puddle is killed right after.
            conflicts = a.status()["conflicts"]
            err, made = v.call(5, struct.pack(">Q", 1) + wire_str("save.tmp") + struct.pack(">BI", 0, 0o644))
            assert err == 0, f"create: errno {err}"
            saved = b"saved by alice"
            err, _ = v.call(11, struct.pack(">QQI", Reader(made).attr().id, 0, len(saved)) + saved)
            assert err == 0, f"write: errno {err}"
            err, _ = v.call(7, struct.pack(">Q", 1) + wire_str("save.tmp") + struct.pack(">Q", 1) + wire_str("from-bob.txt"))
            assert err == 0, f"rename: errno {err}"
            a.stop(signal.SIGKILL)
        finally:
            v.close()

        a.start()
        current = lambda: [x["size"] for x in json.loads(a.cli("history", "from-bob.txt", "--json"))["versions"] if x.get("current")]
        until("the save is shared after the restart", lambda: current() == [len(saved)], 60)
        a.settled()
        assert a.status()["conflicts"] == conflicts, "the version that was saved over came back as a conflict copy"
        t.ok("a save by renaming survives a kill right after it, with no conflict copy")

        a.stop()
        assert a.proc.returncode == 0, "shutdown failed"
        assert not sock.exists(), "the socket is left behind after puddle stops"
        t.ok("a clean shutdown removes the socket")
    finally:
        shutil.rmtree(sockdir, ignore_errors=True)


def chunked(t):
    """A large file is stored in chunks, small edits grow storage by only a few MB,
    older versions restore byte for byte, `puddle leave` exports intact, and storage keeps
    every chunk across restarts, and a link to the file downloads from storage alone."""
    a = t.node("alice", flags=[])
    orig = os.urandom(30 * MB)
    (a.work / "video.bin").write_bytes(orig)
    a.create("--mode", "replicate", "--replicas", "3").start()
    assert a.status()["replicas"] == 3
    box = t.admit(a, t.node("box", flags=[]), "storage")
    b = t.admit(a, t.node("bob", flags=[]))

    versions = lambda n: json.loads(n.cli("history", "video.bin", "--json"))["versions"]

    until("alice, box, and bob all hold v1", lambda: (
        a.status()["files"] == 1
        and a.status()["shared"] == 1
        and a.status()["unindexed"] == 0
        and a.status()["only_here"] == 0
        and (a.peer("box") or {}).get("files") == 1
        and (a.peer("bob") or {}).get("files") == 1
        and b.status()["files"] == 1
        and box.status()["cached"] >= sealed(len(orig))
        and b.status()["cached"] == box.status()["cached"]
    ), 90)
    assert not leaks(box.home, [b"video.bin", orig[:1024], orig[15 * MB:15 * MB + 1024]])
    before_cached = box.status()["cached"]
    before_blobs = box.status()["files"]
    assert a.status()["used_bytes"] == before_cached
    until("all three confirmed copies count", lambda: a.status()["inventory"] == {"held": 1, "needs_backup": 0})
    assert a.peer("box")["held_files"] == a.peer("bob")["held_files"] == 1
    assert before_blobs > 1, f"expected multiple blobs on storage, got {before_blobs}"
    t.ok(f"30 MB chunked file replicated to storage and bob ({before_cached / MB:.2f} MB in {before_blobs} blobs)")

    # Insert a few bytes near the start: CDC should keep almost all chunks unchanged.
    edited = orig[:100] + b"INSERTED!" + orig[100:]
    (a.work / "video.bin").write_bytes(edited)
    until("bob sees both versions with exact real sizes", lambda: (
        sorted(v["size"] for v in versions(b)) == [len(orig), len(edited)]
        and [v["size"] for v in versions(b) if v.get("current")] == [len(edited)]
    ), 90)
    until("storage and bob replicate the new version", lambda: (
        a.status()["unindexed"] == 0
        and a.status()["only_here"] == 0
        and (a.peer("box") or {}).get("files") == 2
        and (a.peer("bob") or {}).get("files") == 2
        and box.status()["cached"] > before_cached
        and b.status()["cached"] == box.status()["cached"]
    ), 90)
    after_cached = box.status()["cached"]
    after_blobs = box.status()["files"]
    growth = after_cached - before_cached
    # Only the parts that changed are new: most chunks are already here.
    assert 0 < growth < 6 * MB, f"storage grew by {growth / MB:.2f} MB ({after_blobs - before_blobs} blobs)"
    t.ok(f"inserting 9 bytes near start grew storage by {growth / MB:.2f} MB "
         f"({after_blobs - before_blobs} new blobs; {before_cached / MB:.2f} MB -> {after_cached / MB:.2f} MB)")

    # Verify the new version exports byte-for-byte via a clean `puddle leave` (also exercises
    # a member leaving while storage is running).
    a.cli("set", "--mode", "replicate", "--replicas", "4")
    c = t.admit(a, t.node("carol", flags=[]))
    until("carol holds v2", lambda: (a.peer("carol") or {}).get("files") == 2 and c.status()["cached"] == after_cached, 90)
    r = subprocess.run([BIN, "--home", str(c.home), "--pool", POOL, "leave", "--files-to", str(c.dir)],
                       capture_output=True, text=True, env=c.env(), timeout=120)
    assert r.returncode == 0, r.stderr
    c.proc = None
    assert (c.dir / f"{POOL} (left puddle)" / "video.bin").read_bytes() == edited
    t.ok("new version arrived intact and `puddle leave` exported it byte for byte")

    # Restore the older version on bob (no readable copy in bob's work folder).
    orig_ver = next(v["version"] for v in versions(b) if not v.get("current"))
    b.cli("restore", "video.bin", orig_ver)
    for n in (a, b):
        until(f"{n.name} shows restored v1",
              lambda: [v["size"] for v in versions(n) if v.get("current")] == [len(orig)], 60)

    # Restart every device (one at a time so peers reconnect without a relay or discovery)
    # and wait over 90 s: storage must not delete anything.
    box.stop()
    box.start().wait_role("storage")
    for n in (a, b):
        n.hears("box")
    for n in (a, b):
        n.stop()
        n.start()
        n.hears("box")
        box.hears(n.name)
    time.sleep(95)
    assert box.status()["cached"] == after_cached, (box.status()["cached"], after_cached)
    assert box.status()["files"] == after_blobs, (box.status()["files"], after_blobs)
    assert a.status()["only_here"] == 0 and a.status()["files"] == 1 and b.status()["files"] == 1
    t.ok(f"after restarts and 95 s storage still holds all {after_blobs} blobs ({after_cached / MB:.2f} MB)")

    # A link to the restored 30 MB file, taken while alice runs. Then stop alice and bob: a
    # stranger downloads the file from storage alone, byte for byte.
    link = a.cli("share", "video.bin")
    a.stop()
    b.stop()
    guest = t.node("guest")
    guest.cli("get", link, "--to", str(guest.dir / "video.bin"), "--relay", "none", "--no-discovery")
    assert (guest.dir / "video.bin").read_bytes() == orig
    t.ok("with alice and bob stopped, a link to the 30 MB file downloads it byte for byte from storage")

    # With alice and bob stopped, bob's `puddle leave` saves the restored older version from its
    # local blobs, byte for byte.
    r = subprocess.run([BIN, "--home", str(b.home), "--pool", POOL, "leave", "--force", "--files-to", str(b.dir)],
                       capture_output=True, text=True, env=b.env(), timeout=120)
    assert r.returncode == 0, r.stderr
    assert (b.dir / f"{POOL} (left puddle)" / "video.bin").read_bytes() == orig
    t.ok("restored older version saved byte for byte by `puddle leave`")


def shared_root(t):
    """The shared read-only Puddle root lists mounted pools only."""
    a = t.node("alice", flags=[])
    (a.work / "note.txt").write_text("hello root")
    a.create()
    # A pool whose name looks like a domain is treated like any other pool.
    a.cli("create", "kmbr.io", "--name", "alice")
    kmbr_work = a.home / "pools/kmbr.io/work"
    kmbr_work.mkdir(parents=True, exist_ok=True)
    (kmbr_work / "note.txt").write_text("hello kmbr")
    sockdir = pathlib.Path(tempfile.mkdtemp(dir="/private/tmp")) if sys.platform == "darwin" else None
    if sockdir is not None:
        a.extra_env = {"PUDDLE_TEST_NO_ATTACH": "1", "PUDDLE_SOCKET_DIR": str(sockdir)}
    log = a.dir / "root.log"

    def start_supervisor():
        a.proc = subprocess.Popen(
            [BIN, "--home", str(a.home), "start", "--relay", "none", "--no-discovery"],
            stdout=open(log, "a"), stderr=subprocess.STDOUT, env=a.env(),
        )
        until("supervisor holds its lock", lambda: (a.home / "start.lock").exists())

    def root_status():
        return json.loads(a.cli("root", "status", "--json"))

    try:
        before = root_status()
        assert before["enabled"] is False and before["mounted"] is False and before["entries"] == [], before

        start_supervisor()
        until("both pools are mounted", lambda: all(
            p.get("status") and p["status"].get("mount") is not None
            for p in json.loads(a.cli("pools", "--json"))
        ) and len(json.loads(a.cli("pools", "--json"))) == 2, 30)
        a.cli("root", "on")

        until("shared root is mounted with both pools", lambda: (
            (st := root_status()) and st["mounted"] and len(st["entries"]) == 2
        ), 20)
        st = root_status()
        by_name = {e["name"]: e for e in st["entries"]}
        assert set(by_name) == {POOL, "kmbr.io"}, by_name
        assert by_name[POOL]["kind"] == "pool" and by_name[POOL]["target"], by_name
        assert by_name["kmbr.io"]["kind"] == "pool" and by_name["kmbr.io"]["target"], by_name
        t.ok("puddle root on mounts the shared root with mounted pools only")

        if sys.platform == "darwin":
            # Connect directly to the FSKit root socket (works even without the signed extension).
            def find_root_volume():
                for sock in sorted(sockdir.glob("*.sock")):
                    try:
                        v = Volume(str(sock))
                        version, name, root_attr = v.hello()
                        if version == 2 and name == "Puddle" and root_attr.id == 1 and root_attr.dir:
                            return v, sock
                        v.close()
                    except Exception:
                        pass
                return None

            v, root_sock = until("root volume answers HELLO as Puddle", find_root_volume, 20)
            try:
                assert stat.S_IMODE(os.stat(root_sock).st_mode) == 0o600
                names = v.list(1)
                assert set(names) == {POOL, "kmbr.io"}, names
                err, _ = v.lookup(1, "stranger.example")
                assert err == errno.ENOENT, err
                err, _ = v.call(5, struct.pack(">Q", 1) + wire_str("blocked") + b"\x00" + struct.pack(">I", 0o644))
                assert err == errno.EROFS, err

                err, kmbr = v.lookup(1, "kmbr.io")
                assert err == 0 and not kmbr.dir, (err, kmbr)
                err, body = v.call(17, struct.pack(">Q", kmbr.id))
                assert err == 0, err
                r = Reader(body)
                r.attr()
                assert r.str() == by_name["kmbr.io"]["target"]

                v.pushes.clear()
                a.cli("--pool", "kmbr.io", "set", "--mount", "off")
                v.wait_push(2, kmbr.id)
                v.wait_push(1, 1)
                assert set(v.list(1)) == {POOL}
                t.ok("macOS FSKit root serves Puddle volume symlinks and live push updates")
            finally:
                v.close()
        else:
            root_path = pathlib.Path(st["path"])
            assert os.path.ismount(root_path), root_path
            assert (root_path / POOL / "note.txt").read_text() == "hello root"
            assert (root_path / "kmbr.io/note.txt").read_text() == "hello kmbr"
            info_file = json.loads(a.cli("info", str(root_path / "kmbr.io/note.txt"), "--json"))
            assert info_file["pool"] == "kmbr.io", info_file
            info_dir = json.loads(a.cli("info", str(root_path / POOL), "--json"))
            assert info_dir["pool"] == POOL, info_dir
            assert not (root_path / "stranger.example").exists()
            try:
                (root_path / "blocked").write_text("no")
                raise AssertionError("shared root accepted a write")
            except OSError as e:
                assert e.errno == errno.EROFS, e
            a.cli("--pool", "kmbr.io", "set", "--mount", "off")
            until("unmounted pool disappears from FUSE root",
                  lambda: not (root_path / "kmbr.io").exists(), 15)
            t.ok("Linux FUSE root serves pool symlinks, puddle info and live updates")

        a.cli("root", "off")
        until("shared root unmounts on puddle root off", lambda: not root_status()["mounted"] and not root_status()["enabled"], 20)
        if sys.platform != "darwin":
            assert not os.path.ismount(st["path"]) and not pathlib.Path(st["path"]).exists()
        t.ok("puddle root off cleanly unmounts and disables the shared root")
    finally:
        a.stop()
        if sockdir is not None:
            shutil.rmtree(sockdir, ignore_errors=True)


SCENARIOS = [enrollment, enrollment_approval, enrollment_via_storage, shared_root, chunked, phone, storage_policy, offloading, keeping, sharing, editing, conflicts, history, long_history, storage, spread_storage, mount_fails, growing_storage, repairing, dot_names, open_files, file_info, links, invites, removing, recovery, recovery_twice, restored_admin, unlisted, leaving, leaving_unmerged, leaving_interrupted,
             every_pool, sign_in_key, join_at_start, docker_entrypoint, snapshots, tag_replication, swarming, crashing, coming_back, publication_crash, replicating, replicating_many,
             offline_files, offline_partial, storage_full, settings, mass_deletion, mass_overwrite]
if sys.platform == "linux":
    SCENARIOS.append(linux_files)
SCENARIOS.append(storage_recovery)
SCENARIOS.append(code_on_storage)
if sys.platform == "darwin":
    SCENARIOS.append(mac_volume)
if os.environ.get("PUDDLE_PREVIOUS"):
    SCENARIOS.append(mixed_versions)


if __name__ == "__main__":
    chosen = [s for s in SCENARIOS if len(sys.argv) < 2 or s.__name__ in sys.argv[1:]]
    unknown = set(sys.argv[1:]) - {s.__name__ for s in SCENARIOS}
    if unknown:
        sys.exit(f"no such scenario: {', '.join(sorted(unknown))}")
    os.mkdir(TMP / "bin")
    shutil.copy2(BUILT, BIN)
    if mixed_versions in chosen or phone in chosen and os.environ.get("PUDDLE_PREVIOUS"):
        shutil.copy2(os.environ["PUDDLE_PREVIOUS"], TMP / "bin/previous")
    pools = [Pool(s) for s in chosen]
    with ThreadPoolExecutor(max_workers=JOBS) as ex:
        results = list(ex.map(Pool.run, pools))
    # Pool.run gives True for a pass, False for a failure and None for a skip.
    failed = [p.name for p, r in zip(pools, results) if r is False]
    skipped = [p.name for p, r in zip(pools, results) if r is None]
    passed = sum(r is True for r in results)
    leftover = [m for p in pools for n in p.nodes for m in n.mount_paths() if os.path.ismount(m)]
    if failed or leftover:
        failed.extend(f"still mounted: {m}" for m in leftover)
        sys.exit(f"FAILED: {', '.join(failed)}; logs kept in {TMP}")
    shutil.rmtree(TMP, ignore_errors=True)
    if skipped:
        print(f"no failures: {passed} passed, {len(skipped)} skipped ("
              f"{', '.join(skipped)}), 0 failed ({len(pools)} scenarios, {JOBS} at once, slow x{SLOW:g})")
    else:
        print(f"all passed ({len(pools)} scenarios, {JOBS} at once, slow x{SLOW:g})")
