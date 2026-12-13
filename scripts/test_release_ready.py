#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Reject release requests outside the signed, tag-only approval boundary."""

import copy
import os
import unittest
from unittest.mock import patch

import check_release_ready as ready

COMMIT = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


class ReleaseReadyTests(unittest.TestCase):
    def setUp(self):
        self.env = {
            "RELEASE_TAG": "v1.1.0",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/tags/v1.1.0",
        }
        self.responses = {
            "/git/ref/tags/v1.1.0": {"object": {"type": "tag", "sha": "tag-object"}},
            "/git/tags/tag-object": {
                "tag": "v1.1.0",
                "object": {"type": "commit", "sha": COMMIT},
                "verification": {"verified": True},
            },
            "/environments/release-signing": {
                "can_admins_bypass": False,
                "protection_rules": [
                    {
                        "type": "required_reviewers",
                        "prevent_self_review": True,
                        "reviewers": [1],
                    }
                ],
                "deployment_branch_policy": {
                    "protected_branches": False,
                    "custom_branch_policies": True,
                },
            },
            "/environments/release-signing/deployment-branch-policies": {
                "branch_policies": [
                    {"type": "tag", "name": "v*"},
                ]
            },
            "/rulesets": [{"id": 1}, {"id": 2}],
            "/rulesets/2": {
                "target": "tag",
                "enforcement": "active",
                "conditions": {
                    "ref_name": {"include": ["refs/tags/v*"], "exclude": []}
                },
                "bypass_actors": [
                    {
                        "actor_id": 5,
                        "actor_type": "RepositoryRole",
                        "bypass_mode": "always",
                    }
                ],
                "rules": [{"type": "creation"}],
            },
            "/rulesets/1": {
                "target": "tag",
                "enforcement": "active",
                "conditions": {
                    "ref_name": {"include": ["refs/tags/v*"], "exclude": []}
                },
                # No bypass_actors: GitHub returns it only to a caller with
                # write access to the ruleset, which the workflow's token lacks.
                "rules": [{"type": "update"}, {"type": "deletion"}],
            },
        }

    def run_ready(self):
        with (
            patch.dict(os.environ, self.env, clear=True),
            patch.object(
                ready,
                "api",
                side_effect=lambda path: copy.deepcopy(self.responses[path]),
            ),
            patch.object(ready.subprocess, "check_output", return_value=COMMIT + "\n"),
            patch.object(ready.subprocess, "run") as run,
            patch.object(ready.os.path, "isfile", return_value=True),
        ):
            ready.main()
            run.assert_called_once_with(
                ["git", "merge-base", "--is-ancestor", COMMIT, "origin/main"],
                check=True,
            )

    def test_signed_tag_push_is_accepted(self):
        self.run_ready()

    def test_branch_deployment_is_refused(self):
        self.env["GITHUB_REF"] = "refs/heads/main"
        with self.assertRaisesRegex(ValueError, "version-tag"):
            self.run_ready()

    def test_manual_trigger_is_refused(self):
        self.env["GITHUB_EVENT_NAME"] = "workflow_dispatch"
        with self.assertRaisesRegex(ValueError, "tag push"):
            self.run_ready()

    def test_checkout_must_match_signed_tag(self):
        self.responses["/git/tags/tag-object"]["object"]["sha"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "checkout differs"):
            self.run_ready()

    def test_unsigned_tag_is_refused(self):
        self.responses["/git/tags/tag-object"]["verification"]["verified"] = False
        with self.assertRaisesRegex(ValueError, "signature"):
            self.run_ready()

    def test_signed_tag_name_must_match_release(self):
        self.responses["/git/tags/tag-object"]["tag"] = "v0.9.0"
        with self.assertRaisesRegex(ValueError, "tag name"):
            self.run_ready()

    def test_missing_approval_is_refused(self):
        self.responses["/environments/release-signing"]["protection_rules"] = []
        with self.assertRaisesRegex(ValueError, "approval"):
            self.run_ready()

    def test_missing_creation_rule_is_refused(self):
        self.responses["/rulesets"] = [{"id": 1}]
        with self.assertRaisesRegex(ValueError, "creation ruleset"):
            self.run_ready()

    def test_read_only_rulesets_without_bypass_lists_are_accepted(self):
        for key in ("/rulesets/1", "/rulesets/2"):
            self.responses[key].pop("bypass_actors", None)
        self.run_ready()

    def test_creation_rule_must_cover_version_tags_without_exclusions(self):
        for field, value in (
            ("exclude", ["refs/tags/v1.*"]),
            ("include", ["refs/tags/other-*"]),
        ):
            with self.subTest(field=field):
                original = copy.deepcopy(self.responses["/rulesets/2"])
                self.responses["/rulesets/2"]["conditions"]["ref_name"][field] = value
                with self.assertRaisesRegex(ValueError, "creation ruleset"):
                    self.run_ready()
                self.responses["/rulesets/2"] = original

    def test_widened_environment_is_refused(self):
        self.responses["/environments/release-signing/deployment-branch-policies"][
            "branch_policies"
        ].append({"type": "branch", "name": "*"})
        with self.assertRaisesRegex(ValueError, "only version tags"):
            self.run_ready()

    def test_ruleset_without_deletion_rule_is_refused(self):
        self.responses["/rulesets/1"]["rules"] = [{"type": "update"}]
        with self.assertRaisesRegex(ValueError, "immutable version-tag ruleset"):
            self.run_ready()

    def test_ruleset_without_update_rule_is_refused(self):
        self.responses["/rulesets/1"]["rules"] = [{"type": "deletion"}]
        with self.assertRaisesRegex(ValueError, "immutable version-tag ruleset"):
            self.run_ready()

    def test_ruleset_with_exclusion_is_refused(self):
        self.responses["/rulesets/1"]["conditions"]["ref_name"]["exclude"] = [
            "refs/tags/v1.1.0"
        ]
        with self.assertRaisesRegex(ValueError, "immutable version-tag ruleset"):
            self.run_ready()

    def test_ruleset_not_covering_version_tags_is_refused(self):
        self.responses["/rulesets/1"]["conditions"]["ref_name"]["include"] = [
            "refs/tags/release-*"
        ]
        with self.assertRaisesRegex(ValueError, "immutable version-tag ruleset"):
            self.run_ready()

    def test_inactive_ruleset_is_refused(self):
        self.responses["/rulesets/1"]["enforcement"] = "evaluate"
        with self.assertRaisesRegex(ValueError, "immutable version-tag ruleset"):
            self.run_ready()

    def test_matching_ruleset_after_others_is_accepted(self):
        # As in the live repository: a creation-only tag ruleset and a branch
        # ruleset listed before the immutable one, which alone must match.
        self.responses["/rulesets"] = [{"id": 2}, {"id": 3}, {"id": 1}]
        self.responses["/rulesets/2"] = {
            "target": "tag",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
            "rules": [{"type": "creation"}],
        }
        self.responses["/rulesets/3"] = {
            "target": "branch",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
            "rules": [{"type": "update"}, {"type": "deletion"}],
        }
        self.run_ready()

    def test_branch_ruleset_is_refused(self):
        self.responses["/rulesets/1"]["target"] = "branch"
        with self.assertRaisesRegex(ValueError, "immutable version-tag ruleset"):
            self.run_ready()


if __name__ == "__main__":
    unittest.main()
