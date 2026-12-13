#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Exercise published release admission and actual signature verification on downloads."""

import base64
import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import release_checksums as checksums
import verify_published_release as published


class PublishedTests(unittest.TestCase):
    def exercise(self, change=None, corrupt=False, expected_error=None):
        tag = "v1.1.0"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / "private.pem"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)],
                check=True,
            )
            public = subprocess.check_output(
                ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"]
            )
            artifacts = root / "assets"
            artifacts.mkdir()
            rows = []
            for name in checksums.asset_names(tag):
                data = name.encode()
                (artifacts / name).write_bytes(data)
                rows.append(hashlib.sha256(data).hexdigest() + "  " + name + "\n")
            (artifacts / "SHA256SUMS").write_text("".join(rows))
            subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-sign",
                    "-inkey",
                    str(key),
                    "-rawin",
                    "-in",
                    str(artifacts / "SHA256SUMS"),
                    "-out",
                    str(artifacts / "SHA256SUMS.sig"),
                ],
                check=True,
            )
            release = {
                "tag_name": tag,
                "draft": False,
                "immutable": True,
                "assets": [
                    {"name": p.name, "size": p.stat().st_size}
                    for p in artifacts.iterdir()
                ],
            }
            if change:
                change(release)
            downloads = []

            def gh(*args):
                if args[:2] == ("release", "download"):
                    downloads.append(args)
                    destination = Path(args[-1])
                    for file in artifacts.iterdir():
                        shutil.copyfile(file, destination / file.name)
                    if corrupt:
                        binary = destination / checksums.asset_names(tag)[0]
                        data = binary.read_bytes()
                        binary.write_bytes(bytes([data[0] ^ 1]) + data[1:])
                    return ""
                if "/releases/tags/" in args[-1]:
                    return json.dumps(release)
                if "/git/ref/" in args[-1]:
                    return json.dumps({"object": {"type": "tag", "sha": "tag-sha"}})
                return json.dumps(
                    {
                        "tag": tag,
                        "verification": {"verified": True},
                        "object": {"type": "commit", "sha": "a" * 40},
                    }
                )

            with (
                patch.object(
                    checksums, "PUBLIC_DER", base64.b64encode(public).decode()
                ),
                patch.object(published, "gh", side_effect=gh),
            ):
                if expected_error:
                    with self.assertRaisesRegex(ValueError, expected_error):
                        published.verify_published(tag)
                else:
                    published.verify_published(tag)
            return downloads

    def test_public_download_signature_and_version(self):
        self.assertEqual(len(self.exercise()), 1)

    def test_mutable_release_refused_before_download(self):
        self.assertEqual(
            self.exercise(
                lambda r: r.update(immutable=False), expected_error="immutability"
            ),
            [],
        )

    def test_wrong_release_refused_before_download(self):
        self.assertEqual(
            self.exercise(
                lambda r: r.update(tag_name="v1.1.1"), expected_error="identity"
            ),
            [],
        )

    def test_incomplete_asset_set_refused(self):
        self.assertEqual(
            self.exercise(lambda r: r["assets"].pop(), expected_error="asset set"), []
        )

    def test_corrupt_download_refused(self):
        self.exercise(corrupt=True, expected_error="digest mismatch")


if __name__ == "__main__":
    unittest.main()
