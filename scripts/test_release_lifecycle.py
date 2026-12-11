#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Keep promotion metadata-only, audit failures visible and incidents bounded."""

import json
import os
import subprocess
import unittest
from unittest.mock import patch

import audit_releases
import promote_release
import release_incident


class LifecycleTests(unittest.TestCase):
    def test_promotion_only_reads_metadata_and_edits_latest(self):
        metadata = {"tag_name": "v1.1.0", "draft": False, "immutable": True}
        with (
            patch.dict(os.environ, {"RELEASE_TAG": "v1.1.0"}, clear=True),
            patch.object(
                promote_release.subprocess,
                "check_output",
                return_value=json.dumps(metadata),
            ) as read,
            patch.object(promote_release.subprocess, "run") as write,
        ):
            promote_release.main()
            self.assertEqual(read.call_args.args[0][1], "api")
            self.assertEqual(write.call_args.args[0][-1], "--latest=true")
            self.assertNotIn(
                "download", str(read.call_args_list) + str(write.call_args_list)
            )

    def test_prerelease_is_never_promoted(self):
        with (
            patch.dict(os.environ, {"RELEASE_TAG": "v1.1.0-rc.1"}, clear=True),
            patch.object(promote_release.subprocess, "check_output") as read,
            patch.object(promote_release.subprocess, "run") as write,
        ):
            promote_release.main()
            read.assert_not_called()
            write.assert_not_called()

    def test_mutable_release_is_never_promoted(self):
        with (
            patch.dict(os.environ, {"RELEASE_TAG": "v1.1.0"}, clear=True),
            patch.object(
                promote_release.subprocess,
                "check_output",
                return_value='{"tag_name":"v1.1.0","draft":false,"immutable":false}',
            ),
            patch.object(promote_release.subprocess, "run") as write,
        ):
            with self.assertRaises(ValueError):
                promote_release.main()
            write.assert_not_called()

    def test_audit_skips_drafts_and_verifies_published_release_dependencies(self):
        releases = [
            [
                {"draft": True, "tag_name": "v1.1.0-rc.1"},
                {"draft": False, "tag_name": "v1.1.0"},
            ]
        ]
        with (
            patch.object(audit_releases, "gh", return_value=json.dumps(releases)),
            patch.object(audit_releases, "verify_published") as verify,
            patch.object(audit_releases, "output"),
        ):
            audit_releases.main()
            verify.assert_called_once_with("v1.1.0", audit_dependencies=True)

    def test_audit_failure_never_becomes_success(self):
        with (
            patch.object(
                audit_releases,
                "gh",
                return_value='[[{"draft":false,"tag_name":"v1.1.0"}]]',
            ),
            patch.object(
                audit_releases,
                "verify_published",
                side_effect=subprocess.CalledProcessError(1, "gh"),
            ),
            patch.object(audit_releases, "output") as output,
        ):
            with self.assertRaises(ValueError):
                audit_releases.main()
            self.assertEqual(
                output.call_args_list[-1].args, ("audit_outcome", "failure")
            )

    def test_existing_incident_is_not_duplicated(self):
        title = "RELEASE INCIDENT: v1.1.0"
        with (
            patch.dict(os.environ, {"RELEASE_TAG": "v1.1.0"}, clear=True),
            patch("sys.argv", ["incident"]),
            patch.object(
                release_incident.subprocess,
                "check_output",
                return_value=json.dumps([{"title": title}]),
            ) as read,
            patch.object(release_incident.subprocess, "run") as write,
        ):
            release_incident.main()
            read.assert_called_once()
            write.assert_not_called()

    def test_new_incident_links_run_and_preserves_release_evidence(self):
        with (
            patch.dict(
                os.environ,
                {
                    "RELEASE_TAG": "v1.1.0",
                    "GITHUB_RUN_ID": "123",
                    "RELEASE_CLEANUP": "failed",
                },
                clear=True,
            ),
            patch("sys.argv", ["incident"]),
            patch.object(
                release_incident.subprocess, "check_output", return_value="[]"
            ),
            patch.object(release_incident.subprocess, "run") as write,
        ):
            release_incident.main()
            command = write.call_args.args[0]
            self.assertIn("--body", command)
            self.assertIn("actions/runs/123", command[-1])
            self.assertIn("never move or reuse", command[-1])


if __name__ == "__main__":
    unittest.main()
