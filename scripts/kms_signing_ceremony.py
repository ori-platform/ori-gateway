#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Run the gateway key possession ceremony using an interactive MFA prompt."""

import base64
import getpass
import hashlib
import json
import os
import secrets
import subprocess
import tempfile
from pathlib import Path

from release_checksums import KEY_ARN, PUBLIC_DER


def main():
    code = getpass.getpass("AWS MFA code (not recorded): ")
    response = json.loads(
        subprocess.check_output(
            [
                "aws",
                "sts",
                "assume-role",
                "--role-arn",
                "arn:aws:iam::825385241658:role/ori-gateway-release-signer",
                "--role-session-name",
                "gateway-key-ceremony",
                "--duration-seconds",
                "900",
                "--serial-number",
                "arn:aws:iam::825385241658:mfa/ori",
                "--token-code",
                code,
            ]
        )
    )
    credentials = response["Credentials"]
    env = dict(
        os.environ,
        AWS_ACCESS_KEY_ID=credentials["AccessKeyId"],
        AWS_SECRET_ACCESS_KEY=credentials["SecretAccessKey"],
        AWS_SESSION_TOKEN=credentials["SessionToken"],
    )
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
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
                ],
                env=env,
            )
        )
        if public["PublicKey"] != PUBLIC_DER:
            raise ValueError("unexpected public key")
        message = b"ori.gateway.release-key-ceremony.v1\x00" + secrets.token_bytes(32)
        (root / "challenge").write_bytes(message)
        signed = json.loads(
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
                    "fileb://" + str(root / "challenge"),
                ],
                env=env,
            )
        )
        (root / "signature").write_bytes(
            base64.b64decode(signed["Signature"], validate=True)
        )
        (root / "public.der").write_bytes(base64.b64decode(PUBLIC_DER, validate=True))
        command = [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            str(root / "public.der"),
            "-rawin",
            "-in",
            str(root / "challenge"),
            "-sigfile",
            str(root / "signature"),
        ]
        subprocess.run(command, check=True)
        (root / "challenge").write_bytes(message[:-1] + bytes([message[-1] ^ 1]))
        if subprocess.run(command, check=False, capture_output=True).returncode == 0:
            raise ValueError("mutated challenge was accepted")
        print("Gateway KMS challenge verified; one-byte mutation rejected.")
        print(
            "Raw public-key SHA256:",
            hashlib.sha256(base64.b64decode(PUBLIC_DER)[-32:]).hexdigest(),
        )
    # Temporary session credentials were held in memory only; never printed or written.


if __name__ == "__main__":
    main()
