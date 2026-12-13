#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Audit every published gateway binary release without executing release code."""

import base64
import json
import subprocess

from verify_published_release import REPO, gh, output, verify_published


def report(text):
    output("audit_report", base64.b64encode(text[:12000].encode()).decode("ascii"))


def main():
    output("audit_outcome", "failure")
    report("Audit did not complete; inspect this run for the failing step.")
    pages = json.loads(
        gh("api", "--paginate", "--slurp", f"repos/{REPO}/releases?per_page=100")
    )
    checked = 0
    failures = []
    for page in pages:
        for release in page:
            if release["draft"]:
                continue
            tag = release["tag_name"]
            try:
                verify_published(tag, audit_dependencies=True)
                checked += 1
            except (
                ValueError,
                OSError,
                KeyError,
                TypeError,
                subprocess.SubprocessError,
            ) as error:
                failures.append(f"{tag}: {error}")
    if failures:
        report("\n".join(failures))
        raise ValueError("published release audit failed: " + "; ".join(failures))
    output("audit_outcome", "success")
    print(f"Published releases verified: {checked}. No binary release is executed.")
    if checked == 0:
        print("No published releases exist yet; no release verification is claimed.")


if __name__ == "__main__":
    main()
