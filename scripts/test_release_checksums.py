#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Exercise actual Ed25519 verification, digest checks and exact asset admission."""

import base64
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

import release_checksums as release


class ReleaseTests(unittest.TestCase):
    def test_signature_and_mutations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private = root / "key.pem"
            public = root / "key.der"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                check=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "pkey",
                    "-in",
                    str(private),
                    "-pubout",
                    "-outform",
                    "DER",
                    "-out",
                    str(public),
                ],
                check=True,
            )
            anchor = release.PUBLIC_DER
            release.PUBLIC_DER = base64.b64encode(public.read_bytes()).decode()
            try:
                for name in release.asset_names("v1.1.0"):
                    (root / name).write_bytes(name.encode())
                sums = "".join(
                    hashlib.sha256((root / name).read_bytes()).hexdigest()
                    + "  "
                    + name
                    + "\n"
                    for name in release.asset_names("v1.1.0")
                )
                (root / "SHA256SUMS").write_text(sums)
                subprocess.run(
                    [
                        "openssl",
                        "pkeyutl",
                        "-sign",
                        "-inkey",
                        str(private),
                        "-rawin",
                        "-in",
                        str(root / "SHA256SUMS"),
                        "-out",
                        str(root / "SHA256SUMS.sig"),
                    ],
                    check=True,
                )
                release.verify(root, "v1.1.0")
                with self.assertRaises(ValueError):
                    release.verify(root, "v1.1.1")
                signature = (root / "SHA256SUMS.sig").read_bytes()
                (root / "SHA256SUMS.sig").write_bytes(
                    bytes([signature[0] ^ 1]) + signature[1:]
                )
                with self.assertRaises(subprocess.CalledProcessError):
                    release.verify(root, "v1.1.0")
                (root / "SHA256SUMS.sig").write_bytes(signature)
                release.PUBLIC_DER = anchor
                with self.assertRaises(subprocess.CalledProcessError):
                    release.verify(root, "v1.1.0")
                (root / release.asset_names("v1.1.0")[0]).write_bytes(b"modified")
                with self.assertRaises(ValueError):
                    release.validate(root, "v1.1.0")
                (root / "SHA256SUMS").write_text(sums + "0" * 64 + "  unexpected\n")
                with self.assertRaises(ValueError):
                    release.validate(root, "v1.1.0")
            finally:
                release.PUBLIC_DER = anchor


if __name__ == "__main__":
    unittest.main()
