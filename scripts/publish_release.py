#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Publish the exact verified gateway asset set, then verify public delivery."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

from release_checksums import asset_names, verify
from verify_published_release import output

REPO = "ori-platform/ori-gateway"


def release_assets(tag):
    return {*asset_names(tag), "SHA256SUMS", "SHA256SUMS.sig"}


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def main():
    tag = os.environ["RELEASE_TAG"]
    assets = release_assets(tag)
    verify(Path("dist"), tag)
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
        *["dist/" + name for name in sorted(assets)],
        "--repo",
        REPO,
    )
    release = json.loads(gh("release", "view", tag, "--repo", REPO, "--json", "assets"))
    if {asset["name"] for asset in release["assets"]} != assets or len(
        release["assets"]
    ) != len(assets):
        raise ValueError("published draft asset set differs")
    with tempfile.TemporaryDirectory() as directory:
        gh("release", "download", tag, "--repo", REPO, "--dir", directory)
        verify(Path(directory), tag)
    gh("release", "edit", tag, "--repo", REPO, "--draft=false", "--latest=false")
    output("published", "true")
    try:
        release = json.loads(gh("api", "repos/" + REPO + "/releases/tags/" + tag))
    except (subprocess.CalledProcessError, json.JSONDecodeError):
        release = None
    if not isinstance(release, dict) or release.get("immutable") is not True:
        output("immutability_outcome", "failure")
        output("cleanup", "failed")
        try:
            gh("release", "delete", tag, "--repo", REPO, "--yes")
        except subprocess.CalledProcessError as error:
            raise RuntimeError(
                "release immutability unconfirmed and cleanup failed; public release may remain"
            ) from error
        output("cleanup", "deleted")
        raise ValueError(
            "release did not become immutable; release removed, tag retained"
        )
    output("immutability_outcome", "success")


if __name__ == "__main__":
    main()
