#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Re-download immutable gateway release assets as data and verify their identity."""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from release_checksums import asset_names, verify

REPO = "ori-platform/ori-gateway"
MAX_ASSET_BYTES = 256 * 1024 * 1024


def output(name, value):
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            stream.write(f"{name}={value}\n")


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True, timeout=120)


def verify_published(tag, audit_dependencies=False):
    expected = {*asset_names(tag), "SHA256SUMS", "SHA256SUMS.sig"}
    release = json.loads(gh("api", f"repos/{REPO}/releases/tags/{tag}"))
    if (
        release.get("tag_name") != tag
        or release.get("draft") is not False
        or release.get("immutable") is not True
    ):
        raise ValueError("published release identity or immutability refused")
    assets = release.get("assets", [])
    if len(assets) != len(expected) or {a["name"] for a in assets} != expected:
        raise ValueError("unexpected published asset set")
    for asset in assets:
        if (
            type(asset.get("size")) is not int
            or not 0 < asset["size"] <= MAX_ASSET_BYTES
        ):
            raise ValueError("published asset size outside bounds")
    ref = json.loads(gh("api", f"repos/{REPO}/git/ref/tags/{tag}"))["object"]
    if ref["type"] != "tag":
        raise ValueError("release tag is not annotated")
    signed = json.loads(gh("api", f"repos/{REPO}/git/tags/{ref['sha']}"))
    if (
        signed.get("tag") != tag
        or signed.get("verification", {}).get("verified") is not True
        or signed.get("object", {}).get("type") != "commit"
    ):
        raise ValueError("release tag signature refused")
    with tempfile.TemporaryDirectory() as directory:
        gh("release", "download", tag, "--repo", REPO, "--dir", directory)
        root = Path(directory)
        if {path.name for path in root.iterdir()} != expected:
            raise ValueError("downloaded asset set differs")
        for asset in assets:
            if (root / asset["name"]).stat().st_size != asset["size"]:
                raise ValueError("downloaded asset size differs")
        verify(root, tag)
        if audit_dependencies:
            for name in asset_names(tag):
                subprocess.run(
                    [
                        "go",
                        "run",
                        "-modfile=tools/go.mod",
                        "golang.org/x/vuln/cmd/govulncheck",
                        "-mode=binary",
                        str(root / name),
                    ],
                    check=True,
                    timeout=180,
                )
    return release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    args = parser.parse_args()
    # Only this executed verification step, not checkout/setup, reports failure.
    output("verification_outcome", "failure")
    verify_published(args.tag)
    output("verification_outcome", "success")
    print("Published release verified:", args.tag)


if __name__ == "__main__":
    main()
