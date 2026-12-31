"""Validate a release against Cargo.toml and the installed apps' update feed."""

import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path


def version_tuple(version):
    if not re.fullmatch(r"(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}", version):
        sys.exit("Use a three-part numeric release version, such as 0.1.0.")
    return tuple(map(int, version.split(".")))


version = os.environ["RELEASE_VERSION"]
requested = version_tuple(version)
package = tomllib.loads(Path("Cargo.toml").read_text())["package"]
if version != package["version"]:
    sys.exit("The release version must match the puddle version in Cargo.toml.")

current = json.loads(Path(sys.argv[1]).read_text())
build = int(subprocess.check_output(["git", "log", "-1", "--format=%ct"], text=True))
if current.get("version") == version and current["build"] == build:
    sys.exit(0)  # Retry after the update feed was already uploaded.
if "version" in current and requested <= version_tuple(current["version"]):
    sys.exit("The release version must increase.")
if build <= current["build"]:
    sys.exit("Installed apps need a commit timestamp newer than the current release.")
