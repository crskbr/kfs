#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Exercise one real pool at a time. Run after cargo build.

    python3 tests/random_pool.py --seed 1 --steps 12
    python3 tests/random_pool.py --minutes 20

The seed chooses actions and data. Ports, device identities, timing and the winner
of a conflict can change on replay. Never use those to choose the next operation.
"""
import argparse
from collections import defaultdict
import json
import math
import os
import random
import secrets
import shutil
import signal
import sys
import time
import traceback

from e2e import BIN, BUILT, MB, Pool, SLOW, TMP, VOLUME, listing, until


def versions(node, path):
    return json.loads(node.cli("history", path, "--json"))["versions"]


class Trial:
    def __init__(self, pool, seed):
        self.pool = pool
        self.rng = random.Random(seed)
        self.ops = []
        self.dirs = set()
        self.live = {}  # path -> current contents, both required for conflicts
        self.past = defaultdict(list)
        self.ids = {}  # bytes -> puddle short version id, learned while current
        self.changed = set()

    def log(self, msg):
        self.ops.append(msg)
        print(f"  {len(self.ops):3}  {msg}", flush=True)

    def start(self):
        count = self.rng.randint(2, 4)
        storage = self.rng.choice([False, True])
        self.log(f"start {count} editors" + (" and storage" if storage else ""))
        # With discovery off, keep the original invite address reachable.
        a = self.pool.node("a", mount=True).create().start().wait_mounted()
        self.editors = [a]
        for name in "bcd"[:count - 1]:
            self.editors.append(self.pool.admit(a, self.pool.node(name, mount=True)).wait_mounted())
        if storage:
            self.pool.admit(a, self.pool.node("box", flags=[]), "storage")

    def put(self, path, *heads):
        # Never modify a conflict again: don't assume which device gets the plain name.
        if path in self.live:
            old, = self.live.pop(path)
            self.past[path].insert(0, old)
        if heads:
            self.live[path] = heads
        self.changed.add(path)

    def check(self, node, paths):
        # Local history can run ahead of index.json. Seeing each edit on *another*
        # editor proves it was published. Capture the id while the actual bytes are
        # still readable, before allowing a later operation to replace them.
        for path in paths:
            vs = versions(node, path)
            heads = self.live.get(path, ())
            current = {v["size"]: v["version"] for v in vs if v.get("current")}
            past = [(v["size"], v["version"]) for v in vs if not v.get("current")]
            want = [(len(b), self.ids[b]) for b in self.past[path]]
            if (len(vs) != len(heads) + len(want)
                    or sorted(current) != sorted(map(len, heads)) or past != want):
                raise ValueError(f"{node.name}/{path}: expected heads {list(map(len, heads))}, "
                                 f"history {want}, got {vs}")
            for b in heads:
                vid = current[len(b)]
                if self.ids.setdefault(b, vid) != vid:
                    raise ValueError(f"{node.name}/{path}: version id changed for {len(b)} bytes")

        names = {d + "/" for d in self.dirs}
        for path, heads in self.live.items():
            names.add(path)
            if len(heads) == 2:
                # Each side must be visible, even if the other is also in history.
                b = (node.mnt / path).read_bytes()
                if b not in heads:
                    raise ValueError(f"{node.name}/{path}: unexpected conflict winner ({len(b)} bytes)")
                other = heads[1] if b == heads[0] else heads[0]
                copy = f"{path} (conflict {self.ids[other]})"
                names.add(copy)
                if (node.mnt / copy).read_bytes() != other:
                    raise ValueError(f"{node.name}/{copy}: wrong conflict contents")
            elif path in paths and (node.mnt / path).read_bytes() != heads[0]:
                raise ValueError(f"{node.name}/{path}: wrong contents, expected {len(heads[0])} bytes")
        actual = listing(node.mnt)
        if actual != names:
            raise ValueError(f"{node.name}: missing {names - actual}, unexpected {actual - names}")
        return names

    def settle(self, final=False):
        paths = sorted(self.past.keys() | self.live.keys() if final else self.changed)

        def agree():
            trees = []
            for n in self.editors:
                try:
                    trees.append(self.check(n, paths))
                except (RuntimeError, OSError) as e:
                    raise ValueError(f"{n.name} checking {paths}: {e}") from e
            if any(t != trees[0] for t in trees):
                raise ValueError(f"conflict names differ: {trees}")
            return True

        # After a crash, old addresses can linger and the index can arrive
        # well before a working route to the only holder of a large file.
        until("editors agree with the model", agree, 150)
        self.changed.clear()

    def data(self, path, prefix=b"", size=0):
        # Distinct sizes per path let us identify both heads without relying on
        # order or on a Python implementation of puddle's content hash.
        used = {len(b) for b in self.past[path] + list(self.live.get(path, ()))}
        n = len(prefix) + (size or self.rng.randint(128, 8192))
        while n in used:
            n += 1
        tag = f"edit-{len(self.ops)}-".encode()
        return prefix + (tag * ((n - len(prefix)) // len(tag) + 1))[:n - len(prefix)]

    def restart(self, n, sig):
        self.log(f"{sig.name} {n.name}, restart")
        assert n.proc.poll() is None, f"{n.name} exited unexpectedly"
        n.stop(sig)
        n.start()
        # A killed process can leave status.json and a stale mount behind.
        until(f"{n.name} reports its new pid and role",
              lambda: (s := n.status()) and s["pid"] == n.proc.pid and s["role"])
        if n.mount:
            n.wait_mounted()
        # A killed device goes back to the list it saved last, and gets newer changes from the
        # others again. The next step may need any of them.
        self.changed |= self.past.keys() | self.live.keys()

    def conflict(self, path):
        b = self.rng.choice(self.editors[1:])
        a = self.rng.choice([n for n in self.editors if n != b])
        self.log(f"stop {b.name}, create {path} independently on {a.name} and {b.name}, restart {b.name}")
        b.stop()
        x = self.data(path)
        y = self.data(path, size=len(x) + 1)
        (a.mnt / path).write_bytes(x)
        # Fresh path, no staged base on either side. Even if gossip beats
        # the startup scan, the offline write never saw the other version.
        (b.work / path).write_bytes(y)
        b.start().wait_mounted()
        self.put(path, x, y)

    def crash(self, path, during):
        n = self.rng.choice(self.editors[1:])
        b = self.data(path, size=12 * MB + len(self.ops))
        self.log(f"{n.name} create {path} and interrupt {during}")
        tmp = n.home / "tmp"
        old = set(tmp.glob("import-*"))
        (n.mnt / path).write_bytes(b)
        if during == "import":
            # Catch sealing in progress. If the window was missed, the crash
            # still tests a completed import. Ignore debris from earlier kills.
            end = time.monotonic() + 6 * SLOW
            while time.monotonic() < end and not set(tmp.glob("import-*")) - old:
                time.sleep(.005)
            if time.monotonic() >= end:
                print("       missed the import window", flush=True)
            self.restart(n, signal.SIGKILL)
            # No promise about an in-flight index generation. This closed,
            # untouched input is still in work and must be scanned on restart
            # unless puddle already committed it and retired the readable copy.
        else:
            a = self.editors[0]

            def begin_copy():
                src = (a.mnt / path).open("rb")
                try:
                    assert src.read(65536) == b[:65536], f"bad first block of {path}"
                    return src
                except BaseException:
                    src.close()
                    raise

            # Kill the source while the receiver has the file open. Read-ahead
            # or another replica may already have supplied the rest.
            with until(f"{a.name} can copy {path}", begin_copy, 150):
                self.restart(n, signal.SIGKILL)
        self.put(path, b)

    def move(self, n, src, dst):
        self.log(f"{n.name} " + (f"rename {src} to {dst}" if dst else f"delete {src}"))
        p = n.mnt / src
        if dst:
            p.rename(n.mnt / dst)
        elif src in self.dirs:
            shutil.rmtree(p)
        else:
            p.unlink()
        for folder in list(self.dirs):
            if folder == src or folder.startswith(src + "/"):
                self.dirs.remove(folder)
                if dst:
                    self.dirs.add(dst + folder[len(src):])
        for path in list(self.live):
            if path == src or path.startswith(src + "/"):
                if dst:
                    self.put(dst + path[len(src):], *self.live[path])
                self.put(path)

    def step(self, i):
        r = self.rng
        n = r.choice(self.editors)
        fresh = f"f{i}"
        files = sorted(p for p, heads in self.live.items() if len(heads) == 1 and len(heads[0]) < MB)
        dirs = sorted(self.dirs)
        restore = sorted(p for p in files if self.past[p])
        choices = ["create", "mkdir", "conflict", "restart", "import", "copy", "pause"]
        if files:
            choices += ["overwrite", "append", "truncate", "rename", "move", "delete"]
        if dirs:
            choices += ["rename folder", "delete folder"]
        if restore:
            choices += ["restore"] * 3
        op = r.choice(choices)
        if op == "restart":
            self.restart(r.choice(self.pool.nodes[1:]), r.choice([signal.SIGKILL, signal.SIGTERM]))
        elif op in ("import", "copy"):
            self.crash(fresh, op)
        elif op == "conflict":
            self.conflict(fresh)
        elif op == "pause":
            other = r.choice([e for e in self.editors if e != n])
            self.log(f"pause {other.name} while {n.name} creates {fresh}")
            other.proc.send_signal(signal.SIGSTOP)
            try:
                b = self.data(fresh)
                (n.mnt / fresh).write_bytes(b)
                until(f"{n.name} imports {fresh}", lambda: versions(n, fresh))
                self.put(fresh, b)
            finally:
                other.proc.send_signal(signal.SIGCONT)
        elif op == "mkdir":
            self.log(f"{n.name} mkdir d{i}")
            (n.mnt / f"d{i}").mkdir()
            self.dirs.add(f"d{i}")
        elif op.endswith("folder"):
            src = r.choice(dirs)
            if op == "delete folder":
                self.move(n, src, None)
            else:
                # Keep paths short, and never move a folder below itself.
                parents = [d for d in dirs if "/" not in d and d != src]
                parent = r.choice([""] + parents) if parents else ""
                self.move(n, src, (parent + "/" if parent else "") + f"d{i}")
        elif op in ("delete", "rename", "move"):
            src = r.choice(files)
            parent = src.rpartition("/")[0]
            if op == "move" and dirs:
                parent = r.choice([d for d in [""] + dirs if d != parent])
            dst = parent + "/" + fresh if parent else fresh
            self.move(n, src, None if op == "delete" else dst)
        elif op == "restore":
            path = r.choice(restore)
            b = r.choice([b for b in self.past[path] if b not in self.live[path]])
            self.log(f"{n.name} restore {path} ({len(b)} bytes)")
            n.cli("restore", path, self.ids[b])
            self.put(path, b)
        else:
            path = r.choice([""] + [d + "/" for d in dirs]) + fresh if op == "create" else r.choice(files)
            self.log(f"{n.name} {op} {path}")
            p = n.mnt / path
            if op == "append":
                old, = self.live[path]
                b = self.data(path, old)
                with p.open("ab") as f:
                    f.write(b[len(old):])
            elif op == "truncate":
                old, = self.live[path]
                b = old[:r.randrange(len(old))] if old else b""
                os.truncate(p, len(b))
                if b == old:
                    return
            else:
                b = self.data(path)
                p.write_bytes(b)
            self.put(path, b)

    def run(self, steps):
        self.start()
        a = self.editors[0]
        self.log("a create docs, docs/base and note")
        (a.mnt / "docs").mkdir()
        self.dirs.add("docs")
        for path in ["docs/base", "note"]:
            b = self.data(path)
            (a.mnt / path).write_bytes(b)
            self.put(path, b)
        self.settle()
        for i in range(steps):
            self.step(i)
            self.settle()
        self.settle(final=True)
        for n in self.pool.nodes:
            assert n.proc.poll() is None and n.status(), f"{n.name} stopped"


def random_pool():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=secrets.randbits(32))
    parser.add_argument("--steps", type=int, default=10)
    parser.add_argument("--minutes", type=float, help="try consecutive seeds until the deadline")
    args = parser.parse_args()
    if args.steps < 1 or (args.minutes is not None and not 0 < args.minutes < math.inf):
        parser.error("steps and minutes must be positive")
    if not VOLUME:
        # Every trial mounts pools, and a skip is not a pass, so exit non-zero.
        shutil.rmtree(TMP, ignore_errors=True)
        sys.exit("skipped: needs the Puddle file system extension")
    (TMP / "bin").mkdir()
    shutil.copy2(BUILT, BIN)
    end = time.monotonic() + 60 * (args.minutes or 0)
    seed = args.seed
    failed = []
    while True:
        pool = Pool(random_pool)
        pool.dir = pool.dir / str(seed)
        trial = Trial(pool, seed)
        print(f"seed {seed}, {args.steps} steps, logs {pool.dir}", flush=True)
        try:
            trial.run(args.steps)
        except Exception:
            traceback.print_exc()
            failed.append(seed)
            print(f"FAILED seed {seed}", flush=True)
            for i, op in enumerate(trial.ops, 1):
                print(f"  {i:3}  {op}")
            print(f"Repeat: python3 tests/random_pool.py --seed {seed} --steps {args.steps}\n"
                  f"Timing and conflict winners may differ. Logs kept in {pool.dir}", flush=True)
        finally:
            for n in pool.nodes:
                n.cleanup()
        if any(os.path.ismount(n.mnt) for n in pool.nodes):
            sys.exit(f"seed {seed}: mount left behind, logs kept in {pool.dir}")
        if seed not in failed:
            shutil.rmtree(pool.dir)
            pool.ok(f"seed {seed} passed ({args.steps} steps)")
        if time.monotonic() >= end:
            break
        seed += 1
    if failed:
        sys.exit(f"Failed seeds {failed}, logs kept in {TMP}")
    shutil.rmtree(TMP)


if __name__ == "__main__":
    random_pool()
