#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Measure what a pool of many small files costs: memory, idle CPU, disk and time.

    cargo build --release && python3 tests/scale.py --files 10000 [--size 2048] [--nodes 1|2] [--idle 30]

Uses PUDDLE_BIN, or target/release/puddle. Everything is in a temporary folder, which is always
removed. Run nothing else that is heavy meanwhile. --hold waits for Return before it
stops, so that a profiler can look at the process whose id it prints.
"""
import argparse, json, os, pathlib, random, re, shutil, signal, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = os.environ.get("PUDDLE_BIN", str(ROOT / "target/release/puddle"))
MAC = sys.platform == "darwin"
UNITS = {"": 1, "B": 1, "K": 1 << 10, "KB": 1 << 10, "M": 1 << 20, "MB": 1 << 20, "G": 1 << 30, "GB": 1 << 30}


def until(what, f, secs):
    end = time.monotonic() + secs
    while not f():
        if time.monotonic() > end:
            raise TimeoutError(f"gave up after {secs:.0f} s waiting until {what}")
        time.sleep(0.25)


class Node:
    def __init__(self, root, name, flags):
        self.name, self.dir, self.flags, self.proc = name, root / name, flags, None
        self.home, self.work = self.dir / "home", self.dir / "home/work"
        self.work.mkdir(parents=True)

    def env(self):
        return {**os.environ, "HOME": str(self.dir), "PUDDLE_LOG": "error"}

    def cli(self, *args):
        r = subprocess.run([BIN, "--home", str(self.home), *args], capture_output=True, text=True, timeout=120, env=self.env())
        if r.returncode:
            raise RuntimeError(r.stderr.strip() or r.stdout.strip())
        return r.stdout.strip()

    def start(self):
        cmd = [BIN, "--home", str(self.home), "--pool", "scale", "start", "--relay", "none", "--no-discovery", "--no-mount", *self.flags]
        self.proc = subprocess.Popen(cmd, stdout=open(self.dir / "log", "a"), stderr=subprocess.STDOUT, env=self.env())
        until(f"{self.name} runs", self.status, 60)

    def status(self):
        if self.proc.poll() is not None:
            raise RuntimeError(f"{self.name} stopped: {(self.dir / 'log').read_text()[-2000:]}")
        try:
            return json.loads(self.cli("--pool", "scale", "status", "--json"))
        except RuntimeError:
            return None

    def shared(self, files):
        s = self.status()
        return s and s["files"] == files and s["unindexed"] == 0

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def cpu(self):
        """Seconds of processor time used so far."""
        out = subprocess.run(["ps", "-o", "time=", "-p", str(self.proc.pid)], capture_output=True, text=True, check=True).stdout
        days, _, rest = out.strip().rpartition("-")
        total = 0.0
        for part in rest.split(":"):
            total = total * 60 + float(part)
        return total + 86400 * int(days or 0)

    def memory(self):
        pid = str(self.proc.pid)
        rss = int(subprocess.run(["ps", "-o", "rss=", "-p", pid], capture_output=True, text=True, check=True).stdout) << 10
        out = {"resident": rss}
        if MAC:
            # What Activity Monitor shows. It counts compressed memory, which `rss` does not.
            text = subprocess.run(["vmmap", "-summary", pid], capture_output=True, text=True).stdout
            for key, label in (("footprint", r"Physical footprint"), ("footprint_peak", r"Physical footprint \(peak\)")):
                if m := re.search(rf"^{label}:\s*([\d.]+)([KMG]?)", text, re.M):
                    out[key] = int(float(m[1]) * UNITS[m[2]])
        return out


def disk(home):
    """Space taken on disk by each entry of the puddle home, and by kind of file in the store."""
    out = {}
    for folder, _, names in os.walk(home):
        rel = pathlib.Path(folder).relative_to(home).parts
        for name in names:
            try:
                size = os.lstat(os.path.join(folder, name)).st_blocks * 512
            except FileNotFoundError:
                continue
            kind = "/".join(rel[:2]) + "/*" + pathlib.Path(name).suffix if rel else name
            out[kind] = out.get(kind, 0) + size
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--files", type=int, default=10_000)
    ap.add_argument("--size", type=int, default=2048)
    ap.add_argument("--nodes", type=int, choices=(1, 2), default=1)
    ap.add_argument("--idle", type=float, default=30)
    ap.add_argument("--hold", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    # A block for each file, twice while it is being shared, and 4 KB for the lists.
    need = a.files * (max(a.size, 4096) * 2 + 4096) * a.nodes + (2 << 30)
    parent = "/var/tmp" if sys.platform == "linux" else None
    if (free := shutil.disk_usage(parent or tempfile.gettempdir()).free) < need:
        sys.exit(f"needs {need >> 20} MB of free disk space, and there are {free >> 20} MB")
    root = pathlib.Path(tempfile.mkdtemp(prefix="puddle-scale-", dir=parent)).resolve()
    patience = 120 + a.files / 50
    nodes, out = [], {"files": a.files, "size": a.size, "nodes": a.nodes}
    say = lambda text: print(text, file=sys.stderr, flush=True)
    try:
        one = Node(root, "one", ["--replicas", "0"])
        nodes.append(one)
        rng = random.Random(1)
        for i in range(a.files):
            p = one.work / f"d{i // 10_000}/e{i // 100}/f{i}.bin"
            if i % 100 == 0:
                p.parent.mkdir(parents=True)
            p.write_bytes(rng.randbytes(a.size))
        one.cli("create", "scale", "--name", "one")
        began = time.monotonic()
        one.start()
        until("every file is shared", lambda: one.shared(a.files), patience)
        out["shared_s"] = round(time.monotonic() - began, 1)
        say(f"shared after {out['shared_s']} s")
        left = lambda: any(names for _, _, names in os.walk(one.work))
        until("the readable copies are gone", lambda: not left(), patience)
        out["settled_s"] = round(time.monotonic() - began, 1)
        if a.nodes == 2:
            two = Node(root, "two", ["--replicas", "2", "--cache", "1T"])
            nodes.append(two)
            two.cli("join", one.cli("invite"), "--name", "two")
            began = time.monotonic()
            two.start()
            until("the second device lists every file", lambda: (s := two.status()) and s["files"] == a.files, patience)
            out["second_lists_s"] = round(time.monotonic() - began, 1)
            until("the second device has every file", lambda: next((p["files"] for p in one.status()["peers"]), 0) >= a.files, patience)
            out["second_has_s"] = round(time.monotonic() - began, 1)
        began = time.monotonic()
        # The folder went with its last readable copy.
        (one.work / "d0").mkdir(exist_ok=True)
        (one.work / "d0/new.bin").write_bytes(rng.randbytes(a.size))
        until("a new file is shared", lambda: one.shared(a.files + 1), patience)
        out["one_change_s"] = round(time.monotonic() - began, 1)
        # Until its readable copy is gone and the last lists are stored.
        until("the new readable copy is gone", lambda: not left(), patience)
        time.sleep(15)
        for n in nodes:
            n.before = n.cpu()
        began = time.monotonic()
        time.sleep(a.idle)
        for n in nodes:
            out[n.name] = {"idle_cpu_percent": round(100 * (n.cpu() - n.before) / (time.monotonic() - began), 2),
                           "memory": n.memory(), "disk": disk(n.home)}
        if a.hold:
            say(f"Look at pid {one.proc.pid}. Return stops puddle and removes the folder.")
            sys.stdin.readline()
    finally:
        for n in nodes:
            n.stop()
        shutil.rmtree(root, ignore_errors=True)
    if a.json:
        print(json.dumps(out, indent=2))
        return
    print(", ".join(f"{k} {v}" for k, v in out.items() if not isinstance(v, dict)))
    for n in nodes:
        r = out[n.name]
        print(f"{n.name}: idle {r['idle_cpu_percent']}% of a core, " + ", ".join(f"{k} {v / 1e6:.0f} MB" for k, v in r["memory"].items()))
        print(f"  disk {sum(r['disk'].values()) / 1e6:.0f} MB: " + ", ".join(f"{k} {v / 1e6:.1f}" for k, v in list(r["disk"].items())[:8]))


if __name__ == "__main__":
    main()
