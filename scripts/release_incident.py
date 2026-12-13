#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Raise a bounded incident after an executed publication check or release audit fails."""

import argparse
import base64
import json
import os
import subprocess

REPO = "ori-platform/ori-gateway"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit", action="store_true")
    args = parser.parse_args()
    subject = "published release audit" if args.audit else os.environ["RELEASE_TAG"]
    title = "RELEASE INCIDENT: " + subject
    # Repeated scheduled failures reuse one open incident rather than flooding issues.
    existing = json.loads(
        subprocess.check_output(
            [
                "gh",
                "issue",
                "list",
                "--repo",
                REPO,
                "--state",
                "open",
                "--search",
                title + " in:title",
                "--json",
                "number,title",
            ],
            text=True,
            timeout=120,
        )
    )
    run = f"https://github.com/{REPO}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    body = (
        f"A release safety check failed. Treat {subject} as not usable until investigated.\n\n"
        f"Run and evidence: {run}\n\n"
        f"Mutable-release cleanup: {os.environ.get('RELEASE_CLEANUP', 'not applicable')}.\n"
        "If cleanup failed, a mutable public release may remain: investigate immediately.\n"
        "Preserve immutable releases and logs; never move or reuse a release tag.\n"
        "Confirm repository immutability and verify all public artifacts before resolving this incident."
    )
    if args.audit and os.environ.get("AUDIT_REPORT"):
        report = base64.b64decode(os.environ["AUDIT_REPORT"], validate=True).decode(
            "utf-8"
        )
        body += "\n\nCurrent audit failures (full details in the run logs):\n" + report
    matching = next((issue for issue in existing if issue["title"] == title), None)
    if matching is not None:
        subprocess.run(
            [
                "gh",
                "issue",
                "comment",
                str(matching["number"]),
                "--repo",
                REPO,
                "--body",
                body,
            ],
            check=True,
            timeout=120,
        )
        return
    subprocess.run(
        ["gh", "issue", "create", "--repo", REPO, "--title", title, "--body", body],
        check=True,
        timeout=120,
    )


if __name__ == "__main__":
    main()
