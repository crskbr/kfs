"""Exercise the release gate without contacting GitHub or publishing anything."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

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
