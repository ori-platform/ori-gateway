#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Publish the exact verified gateway asset set, then verify public delivery."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

from release_checksums import NAMES, verify

REPO = "ori-platform/ori-gateway"
ASSETS = {*NAMES, "SHA256SUMS", "SHA256SUMS.sig"}


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def main():
    tag = os.environ["RELEASE_TAG"]
    verify(Path("dist"))
    # This must fail before creating or exposing a release on disabled/unknown settings.
    protection_env = dict(os.environ)
    protection_env["GH_TOKEN"] = os.environ["ORI_RELEASE_PROTECTION_READ_TOKEN"]
    if not protection_env["GH_TOKEN"]:
        raise ValueError("release protection read credential missing")
    immutable = json.loads(
        subprocess.check_output(
            ["gh", "api", "repos/" + REPO + "/immutable-releases"],
            env=protection_env,
            text=True,
        )
    )
    if immutable.get("enabled") is not True:
        raise ValueError("immutable releases disabled; nothing published")
    args = [
        "release",
        "create",
        tag,
        "--repo",
        REPO,
        "--verify-tag",
        "--draft",
        "--title",
        tag,
        "--notes-file",
        "docs/releases/" + tag + ".md",
    ]
    if "-rc." in tag:
        args += ["--prerelease", "--latest=false"]
    gh(*args)
    # Leave a failed draft for inspection; never replace assets on an existing release.
    gh(
        "release",
        "upload",
        tag,
        *["dist/" + name for name in sorted(ASSETS)],
        "--repo",
        REPO,
    )
    release = json.loads(gh("api", "repos/" + REPO + "/releases/tags/" + tag))
    if {asset["name"] for asset in release["assets"]} != ASSETS or len(
        release["assets"]
    ) != len(ASSETS):
        raise ValueError("published draft asset set differs")
    with tempfile.TemporaryDirectory() as directory:
        gh("release", "download", tag, "--repo", REPO, "--dir", directory)
        verify(Path(directory))
    gh("release", "edit", tag, "--repo", REPO, "--draft=false")
    release = json.loads(gh("api", "repos/" + REPO + "/releases/tags/" + tag))
    if not release.get("immutable"):
        gh("release", "delete", tag, "--repo", REPO, "--yes")
        raise ValueError(
            "release did not become immutable; release removed, tag retained"
        )
    with tempfile.TemporaryDirectory() as directory:
        gh("release", "download", tag, "--repo", REPO, "--dir", directory)
        verify(Path(directory))


if __name__ == "__main__":
    main()
