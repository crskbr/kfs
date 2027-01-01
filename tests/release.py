"""Check the build workflows and exercise the release gate offline."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

for workflow in Path(".github/workflows").iterdir():
    if workflow.suffix not in (".yml", ".yaml"):
        continue
    for number, line in enumerate(workflow.read_text().splitlines(), 1):
        use = re.match(r"\s*(?:-\s+)?uses:\s+(\S+)(.*)", line)
        if use is None:
            continue
        action, comment = use.groups()
        action = action.strip("'\"")
        if action.startswith(("./", "docker://")):
            continue
        _, _, ref = action.rpartition("@")
        assert re.fullmatch(r"[0-9a-f]{40}", ref) and re.fullmatch(r"\s+# v\d[^\s]*\s*", comment), (
            f"{workflow}:{number}: pin the action to a full commit SHA with a version comment"
        )

version = tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
build = int(subprocess.check_output(["git", "log", "-1", "--format=%ct"]))


def check(allowed, current, requested=version):
    with tempfile.TemporaryDirectory() as directory:
        feed = Path(directory) / "Puddle.json"
        feed.write_text(json.dumps(current))
        result = subprocess.run([sys.executable, "scripts/check-release.py", feed],
                                env=dict(os.environ, RELEASE_VERSION=requested),
                                capture_output=True, text=True)
        assert result.returncode == (0 if allowed else 1), (requested, current, result.stderr)
        assert "Traceback" not in result.stderr, result.stderr


# Upgrade from the old feed, and retry a partially published numbered release.
check(True, {"build": build - 1})
check(True, {"build": build, "version": version})
check(False, {"build": build})
check(False, {"build": build + 1})
check(False, {"build": build - 1, "version": version})
check(False, {"build": build - 1, "version": "9999.9999.9999"})
for bad in ["", "01.0.0", "1.2", "v1.2.3", "1.2.3-rc", "10000.0.0", version + "\n"]:
    check(False, {"build": 0}, bad)
