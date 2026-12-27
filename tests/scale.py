#!/usr/bin/env python3
"""Measure kfs file-count scaling in isolated, temporary pools.

    python3 tests/scale.py --files 10000 [--size 2048] [--nodes 1|2] [--idle 30]
"""
import argparse
import json
import os
import pathlib
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = pathlib.Path(os.environ.get("KFS_BIN", ROOT / "target/release/kfs")).resolve()


def until(what, predicate, timeout=600):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        try:
            result = predicate()
            if result:
                return result
        except (OSError, RuntimeError, ValueError, KeyError) as e:
            last = e
        time.sleep(.2)
    raise RuntimeError(f"timed out waiting for {what}" + (f" (last error: {last})" if last else ""))


class Node:
    def __init__(self, root, name):
        self.dir = root / name
        self.home = self.dir / "home"
        self.work = self.home / "work"
        self.log = self.dir / "log"
        self.work.mkdir(parents=True)
        self.proc = None

    def env(self):
        return {**os.environ, "HOME": str(self.dir), "KFS_LOG": "error"}

    def cli(self, *args):
        p = subprocess.run([str(BIN), "--home", str(self.home), *args], capture_output=True,
                           text=True, timeout=60, env=self.env())
        if p.returncode:
            raise RuntimeError(p.stderr.strip() or p.stdout.strip())
        return p.stdout.strip()

    def start(self):
        with self.log.open("a") as log:
            self.proc = subprocess.Popen([str(BIN), "--home", str(self.home), "--pool", "scale",
                "start", "--relay", "none", "--no-discovery", "--no-mount", "--replicas", "0"],
                stdout=log, stderr=subprocess.STDOUT, env=self.env())
        until(f"{self.dir.name} running", lambda: self.status())

    def status(self):
        try:
            return json.loads(self.cli("--pool", "scale", "status", "--json"))
        except RuntimeError:
            return None

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            self.proc.wait(30)


def disk_parts(home):
    parts = {"blob_data": 0, "database": 0, "index_and_listings": 0, "other": 0}
    for p in home.rglob("*"):
        if not p.is_file():
            continue
        n = p.stat().st_size
        s = str(p.relative_to(home)).lower()
        if "blob" in s:
            key = "blob_data"
        elif any(x in s for x in ("sqlite", ".db", "database")):
            key = "database"
        elif any(x in s for x in ("index", "listing", "tree")):
            key = "index_and_listings"
        else:
            key = "other"
        parts[key] += n
    return parts


def memory(pid):
    out = {"rss_bytes": None, "footprint_bytes": None}
    if sys.platform == "darwin":
        try:
            s = subprocess.run(["/usr/bin/footprint", str(pid)], capture_output=True, text=True, timeout=20).stdout
            import re
            m = re.search(r"Physical footprint:\s*([\d.]+)\s*(K|M|G)?", s, re.I)
            if m:
                out["footprint_bytes"] = int(float(m.group(1)) * {None:1,"K":1024,"M":1<<20,"G":1<<30}[m.group(2).upper() if m.group(2) else None])
        except (OSError, subprocess.TimeoutExpired):
            pass
        try:
            s = subprocess.run(["/usr/bin/vmmap", "-summary", str(pid)], capture_output=True, text=True, timeout=20).stdout
            import re
            m = re.search(r" resident size:\s*([\d.]+)M", s, re.I)
            if m: out["rss_bytes"] = int(float(m.group(1)) * (1<<20))
        except (OSError, subprocess.TimeoutExpired):
            pass
    elif pathlib.Path("/proc", str(pid), "status").exists():
        for line in pathlib.Path("/proc", str(pid), "status").read_text().splitlines():
            if line.startswith("VmRSS:"): out["rss_bytes"] = int(line.split()[1]) * 1024
    return out


def cpu_seconds(pid):
    """Process CPU time as reported by macOS ps (seconds, including all threads)."""
    s = subprocess.run(["/bin/ps", "-o", "time=", "-p", str(pid)], capture_output=True,
                       text=True, timeout=5, check=True).stdout.strip()
    fields = s.split(":")
    if len(fields) == 3:
        return int(fields[0]) * 3600 + int(fields[1]) * 60 + float(fields[2])
    if len(fields) == 2:
        return int(fields[0]) * 60 + float(fields[1])
    return float(fields[0])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--files", type=int, required=True)
    ap.add_argument("--size", type=int, default=2048)
    ap.add_argument("--nodes", type=int, choices=(1, 2), default=1)
    ap.add_argument("--idle", type=int, default=30)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if not BIN.is_file(): ap.error(f"binary not found: {BIN}")
    estimate = a.files * a.size * a.nodes * 2 + (1<<30)
    free = shutil.disk_usage(tempfile.gettempdir()).free
    if free < estimate: ap.error(f"need about {estimate} free bytes; have {free}")
    root = pathlib.Path(tempfile.mkdtemp(prefix="kfs-scale-", dir="/var/tmp" if sys.platform.startswith("linux") else None))
    nodes = []
    try:
        a_node = Node(root, "a"); nodes.append(a_node)
        # Distribute files over 100-item directories; avoid a flat directory.
        rng = random.Random(20261227)
        payloads = []
        for i in range(a.files):
            payload = bytes(rng.randrange(256) for _ in range(a.size))
            payloads.append(payload)
            p = a_node.work / f"d{i//100:06d}" / f"f{i%100:03d}"
            p.parent.mkdir(exist_ok=True)
            p.write_bytes(payload)
        a_node.cli("create", "scale", "--name", "a")
        a_node.start()
        start = time.monotonic()
        expected = a.files
        def settled(n):
            return sum(1 for p in n.work.rglob("*") if p.is_file()) == 0
        until("all files published and readable work copies removed", lambda: settled(a_node), max(600, a.files//100))
        publish_s = time.monotonic() - start
        if a.nodes == 2:
            b = Node(root, "b"); nodes.append(b)
            ticket = a_node.cli("invite", "--role", "editor", "--uses", "1")
            b.cli("join", ticket, "--name", "b")
            b.start()
            until("second node has every file", lambda: len(list((b.home / "blobs").rglob("*"))) >= expected, max(600, a.files//100))
        # Change one file and measure its work copy retirement.
        changed = a_node.work / "changed"
        changed.write_bytes(b"changed" * max(1, a.size//7))
        t = time.monotonic()
        until("changed file published", lambda: not changed.exists(), 180)
        change_s = time.monotonic() - t
        idle_start = cpu_seconds(a_node.proc.pid)
        wall = time.monotonic()
        time.sleep(a.idle)
        cpu_pct = 100 * (cpu_seconds(a_node.proc.pid) - idle_start) / (time.monotonic() - wall)
        result = {"files": a.files, "size": a.size, "nodes": a.nodes, "publish_seconds": publish_s,
                  "changed_publish_seconds": change_s, "idle_seconds": a.idle, "idle_cpu_percent_one_core": cpu_pct,
                  "memory": memory(a_node.proc.pid), "disk_bytes": disk_parts(a_node.home)}
        if a.nodes == 2: result["second_node_seconds"] = time.monotonic() - start - publish_s
        print(json.dumps(result, indent=2) if a.json else result)
    finally:
        for n in nodes: n.stop()
        shutil.rmtree(root, ignore_errors=True)

if __name__ == "__main__": main()
