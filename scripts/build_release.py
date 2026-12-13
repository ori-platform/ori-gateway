#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Build both static gateway targets twice from an authenticated clean checkout."""

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# Import shared policy without dirtying the clean checkout with bytecode.
sys.dont_write_bytecode = True
from release_checksums import VERSION_RE


def build(source, destination, tag):
    if (
        os.environ.get("CGO_ENABLED") != "0"
        or os.environ.get("GOFLAGS") != "-mod=readonly"
    ):
        raise ValueError(
            "static release builds require the declared read-only module environment"
        )
    source = source.resolve()
    destination = destination.resolve()
    if not VERSION_RE.fullmatch(tag):
        raise ValueError("invalid release version")
    if destination.exists():
        raise ValueError("output directory already exists")
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=source):
        raise ValueError("source checkout must be clean")
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=source, text=True
    ).strip()
    tagged = subprocess.check_output(
        ["git", "rev-parse", tag + "^{commit}"], cwd=source, text=True
    ).strip()
    if commit != tagged:
        raise ValueError("source checkout differs from release tag")
    date = subprocess.check_output(
        ["git", "show", "-s", "--format=%cI", "HEAD"], cwd=source, text=True
    ).strip()
    subprocess.run(["go", "mod", "verify"], cwd=source, check=True)
    with tempfile.TemporaryDirectory() as directory:
        stage = Path(directory)
        for arch in ("amd64", "arm64"):
            name = f"ori-gateway-{tag[1:]}-linux-" + arch
            for attempt in ("first", "second"):
                output = stage / attempt / name
                output.parent.mkdir(exist_ok=True)
                subprocess.run(
                    [
                        "go",
                        "build",
                        "-trimpath",
                        "-buildvcs=true",
                        "-ldflags",
                        f"-X main.version={tag} -X main.commit={commit} -X main.buildDate={date}",
                        "-o",
                        str(output),
                        "./cmd/ori-gateway",
                    ],
                    cwd=source,
                    env=dict(os.environ, GOOS="linux", GOARCH=arch),
                    check=True,
                )
            if (stage / "first" / name).read_bytes() != (
                stage / "second" / name
            ).read_bytes():
                raise ValueError("build was not reproducible: " + arch)
        destination.mkdir(parents=True)
        sums = []
        for binary in sorted((stage / "first").iterdir()):
            data = binary.read_bytes()
            target = destination / binary.name
            target.write_bytes(data)
            target.chmod(0o755)
            sums.append(hashlib.sha256(data).hexdigest() + "  " + binary.name + "\n")
        (destination / "SHA256SUMS").write_text("".join(sums), encoding="ascii")


if __name__ == "__main__":
    build(Path(sys.argv[1]), Path(sys.argv[2]), os.environ["RELEASE_TAG"])
