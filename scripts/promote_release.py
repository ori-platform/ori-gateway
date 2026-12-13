#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Promote a final release after read-only reverification, without downloading assets."""

import json
import os
import subprocess

REPO = "ori-platform/ori-gateway"


def main():
    tag = os.environ["RELEASE_TAG"]
    if "-rc." in tag:
        print("Prereleases are never promoted to Latest")
        return
    release = json.loads(
        subprocess.check_output(
            ["gh", "api", f"repos/{REPO}/releases/tags/{tag}"], text=True, timeout=120
        )
    )
    if (
        release.get("tag_name") != tag
        or release.get("draft") is not False
        or release.get("immutable") is not True
    ):
        raise ValueError("refusing to promote an unconfirmed immutable release")
    subprocess.run(
        ["gh", "release", "edit", tag, "--repo", REPO, "--latest=true"],
        check=True,
        timeout=120,
    )


if __name__ == "__main__":
    main()
