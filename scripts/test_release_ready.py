#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Reject manual release requests that cross the reviewed source boundary."""

import copy
import os
import unittest
from unittest.mock import patch

import check_release_ready as ready

COMMIT = "e75a9646425d67757a67b45086cf119fa1a857cd"


class ReleaseReadyTests(unittest.TestCase):
    def setUp(self):
        self.env = {
            "RELEASE_TAG": "v1.0.0",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/main",
        }
        self.responses = {
            "/git/ref/tags/v1.0.0": {"object": {"type": "tag", "sha": "tag-object"}},
            "/git/tags/tag-object": {
                "tag": "v1.0.0",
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
                    {"type": "branch", "name": "main"},
                ]
            },
            "/rulesets": [{"id": 1}],
            "/rulesets/1": {
                "target": "tag",
                "enforcement": "active",
                "conditions": {
                    "ref_name": {"include": ["refs/tags/v*"], "exclude": []}
                },
                "bypass_actors": [],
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
            patch.object(ready.subprocess, "run") as run,
            patch.object(ready.os.path, "isfile", return_value=True),
        ):
            ready.main()
            run.assert_called_once_with(
                ["git", "merge-base", "--is-ancestor", COMMIT, "origin/main"],
                check=True,
            )

    def test_existing_tag_is_accepted_without_building_main(self):
        self.run_ready()

    def test_untrusted_workflow_branch_is_refused(self):
        self.env["GITHUB_REF"] = "refs/heads/unreviewed"
        with self.assertRaisesRegex(ValueError, "main"):
            self.run_ready()

    def test_another_historical_release_needs_reviewed_backfill(self):
        self.env["RELEASE_TAG"] = "v1.1.0"
        with self.assertRaisesRegex(ValueError, "only reviewed"):
            self.run_ready()

    def test_signed_backfill_cannot_select_another_commit(self):
        self.responses["/git/tags/tag-object"]["object"]["sha"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "reviewed v1.0.0 commit"):
            self.run_ready()

    def test_tag_cannot_move_between_jobs(self):
        self.env["EXPECTED_SOURCE_COMMIT"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "moved"):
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

    def test_widened_environment_is_refused(self):
        self.responses["/environments/release-signing/deployment-branch-policies"][
            "branch_policies"
        ].append({"type": "branch", "name": "*"})
        with self.assertRaisesRegex(ValueError, "reviewed main"):
            self.run_ready()


if __name__ == "__main__":
    unittest.main()
