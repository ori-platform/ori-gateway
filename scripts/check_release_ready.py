#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Refuse release signing unless the immutable tag and approval boundary exist."""

import json
import os
import re
import subprocess

BASE = "repos/ori-platform/ori-gateway"


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", BASE + path]))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    tag = os.environ["RELEASE_TAG"]
    require(os.environ["GITHUB_EVENT_NAME"] == "push", "release requires a tag push")
    require(
        os.environ["GITHUB_REF"] == "refs/tags/" + tag,
        "release requires a version-tag deployment",
    )
    require(
        re.fullmatch(
            r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-rc\.[1-9][0-9]*)?", tag
        ),
        "invalid release tag",
    )
    ref = api("/git/ref/tags/" + tag)["object"]
    require(ref["type"] == "tag", "annotated signed tag required")
    signed = api("/git/tags/" + ref["sha"])
    require(signed["tag"] == tag, "signed tag name differs from requested release")
    require(signed["verification"]["verified"], "GitHub could not verify tag signature")
    require(signed["object"]["type"] == "commit", "tag must directly name commit")
    commit = signed["object"]["sha"]
    checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    require(commit == checkout, "checkout differs from tag")
    subprocess.run(
        ["git", "merge-base", "--is-ancestor", commit, "origin/main"], check=True
    )
    environment = api("/environments/release-signing")
    require(
        environment.get("can_admins_bypass") is False,
        "administrator bypass must be disabled",
    )
    reviewers = [
        rule
        for rule in environment["protection_rules"]
        if rule["type"] == "required_reviewers"
    ]
    require(
        any(
            rule.get("prevent_self_review") and rule.get("reviewers")
            for rule in reviewers
        ),
        "independent approval required",
    )
    policies = api("/environments/release-signing/deployment-branch-policies")[
        "branch_policies"
    ]
    admitted = {(p["type"], p["name"]) for p in policies}
    require(
        admitted == {("tag", "v*")},
        "only version tags may deploy",
    )
    require(
        environment.get("deployment_branch_policy")
        == {"protected_branches": False, "custom_branch_policies": True},
        "custom deployment policy required",
    )
    protected = False
    creation_restricted = False
    for summary in api("/rulesets"):
        rule = api("/rulesets/" + str(summary["id"]))
        if rule["target"] != "tag" or rule["enforcement"] != "active":
            continue
        refs = rule.get("conditions", {}).get("ref_name", {})
        kinds = {item["type"] for item in rule["rules"]}
        if (
            "refs/tags/v*" in refs.get("include", [])
            and not refs.get("exclude")
            and "creation" in kinds
            and rule.get("bypass_actors")
            == [
                {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}
            ]
        ):
            creation_restricted = True
        if (
            "refs/tags/v*" in refs.get("include", [])
            and not refs.get("exclude")
            and not rule.get("bypass_actors")
            and {"update", "deletion"} <= kinds
        ):
            protected = True
    require(protected, "immutable version-tag ruleset missing")
    require(
        creation_restricted,
        "version-tag creation must be restricted to repository admins",
    )
    require(
        os.path.isfile("docs/releases/" + tag + ".md"), "reviewed release notes missing"
    )
    print("Release identity and protections: OK")


if __name__ == "__main__":
    main()
