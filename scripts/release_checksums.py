#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Sign or verify the bounded gateway release checksum document using AWS KMS."""

import argparse
import base64
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

KEY_ARN = "arn:aws:kms:eu-west-1:825385241658:key/6ab55c74-514a-400a-96e1-092c175efd6e"
PUBLIC_DER = "MCowBQYDK2VwAyEAtqbIdiSNdovHgQ/TFTxkmHczfZxZibzCGblwTxfv8Ww="
VERSION_RE = re.compile(
    r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-rc\.[1-9][0-9]*)?\Z"
)


def asset_names(version):
    if not VERSION_RE.fullmatch(version):
        raise ValueError("expected version must be a canonical release tag")
    return tuple(
        f"ori-gateway-{version[1:]}-linux-{arch}" for arch in ("amd64", "arm64")
    )


def validate(root, version):
    names = asset_names(version)
    data = (root / "SHA256SUMS").read_bytes()
    if len(data) > 1024:
        raise ValueError("checksum document too large")
    rows = data.decode("ascii").splitlines(keepends=True)
    if len(rows) != len(names):
        raise ValueError("unexpected checksum file set")
    for name, row in zip(names, rows, strict=True):
        if not re.fullmatch(r"[0-9a-f]{64}  " + re.escape(name) + r"\n", row):
            raise ValueError("invalid checksum row")
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != row[:64]:
            raise ValueError("binary digest mismatch: " + name)
    return data


def verify(root, version):
    data = validate(root, version)
    signature = (root / "SHA256SUMS.sig").read_bytes()
    if len(signature) != 64:
        raise ValueError("invalid signature size")
    with tempfile.TemporaryDirectory() as directory:
        key = Path(directory) / "public.der"
        key.write_bytes(base64.b64decode(PUBLIC_DER, validate=True))
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(key),
                "-rawin",
                "-in",
                str(root / "SHA256SUMS"),
                "-sigfile",
                str(root / "SHA256SUMS.sig"),
            ],
            check=True,
        )
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["sign", "verify"])
    parser.add_argument("directory", type=Path)
    parser.add_argument(
        "--version", required=True, help="expected canonical release tag, e.g. v1.1.0"
    )
    args = parser.parse_args()
    if args.operation == "sign":
        validate(args.directory, args.version)
        public = json.loads(
            subprocess.check_output(
                [
                    "aws",
                    "kms",
                    "get-public-key",
                    "--region",
                    "eu-west-1",
                    "--key-id",
                    KEY_ARN,
                ]
            )
        )
        if public["PublicKey"] != PUBLIC_DER:
            raise ValueError("KMS public key differs from reviewed anchor")
        response = json.loads(
            subprocess.check_output(
                [
                    "aws",
                    "kms",
                    "sign",
                    "--region",
                    "eu-west-1",
                    "--key-id",
                    KEY_ARN,
                    "--signing-algorithm",
                    "ED25519_SHA_512",
                    "--message-type",
                    "RAW",
                    "--message",
                    "fileb://" + str(args.directory / "SHA256SUMS"),
                ]
            )
        )
        if (
            response["KeyId"] != KEY_ARN
            or response["SigningAlgorithm"] != "ED25519_SHA_512"
        ):
            raise ValueError("unexpected signing identity")
        (args.directory / "SHA256SUMS.sig").write_bytes(
            base64.b64decode(response["Signature"], validate=True)
        )
    verify(args.directory, args.version)


if __name__ == "__main__":
    main()
