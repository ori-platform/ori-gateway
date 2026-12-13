#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""Exercise draft admission, successful publication and mutable-release cleanup."""

import json
import os
import subprocess
import unittest
from unittest.mock import patch

import publish_release as publish


class PublishTests(unittest.TestCase):
    def run_publication(
        self, immutable=True, bad_assets=False, read_failure=None, cleanup_failure=False
    ):
        calls = []
        state = {"published": False}

        def gh(*args):
            calls.append(args)
            if args[:2] == ("release", "delete") and cleanup_failure:
                raise subprocess.CalledProcessError(1, "gh")
            if args[:2] == ("release", "view"):
                assets = sorted(publish.release_assets("v1.1.0"))
                if bad_assets:
                    assets.pop()
                return json.dumps({"assets": [{"name": name} for name in assets]})
            if args[:2] == ("release", "edit"):
                self.assertTrue(any(call[:2] == ("release", "view") for call in calls))
                state["published"] = True
            if args[0] == "api":
                # The published-by-tag endpoint must never be used for a draft.
                self.assertTrue(
                    state["published"], "draft tag API read would return 404"
                )
                if read_failure == "api":
                    raise subprocess.CalledProcessError(1, "gh")
                if read_failure == "json":
                    return "invalid JSON"
                if read_failure == "shape":
                    return "[]"
                return json.dumps({"immutable": immutable})
            return ""

        with (
            patch.dict(os.environ, {"RELEASE_TAG": "v1.1.0"}, clear=True),
            patch.object(publish, "verify") as verify,
            patch.object(publish, "gh", side_effect=gh),
        ):
            if bad_assets:
                with self.assertRaisesRegex(ValueError, "asset set"):
                    publish.main()
                self.assertFalse(state["published"])
            elif cleanup_failure:
                with self.assertRaisesRegex(RuntimeError, "public release may remain"):
                    publish.main()
            elif not immutable or read_failure:
                with self.assertRaisesRegex(
                    ValueError, "release removed, tag retained"
                ):
                    publish.main()
            else:
                publish.main()
                self.assertEqual(verify.call_count, 2)
            return calls

    def test_successful_publication_reads_draft_through_release_view(self):
        calls = self.run_publication()
        self.assertIn(
            ("release", "view", "v1.1.0", "--repo", publish.REPO, "--json", "assets"),
            calls,
        )
        self.assertFalse(any(call[:2] == ("release", "delete") for call in calls))

    def test_incomplete_draft_is_never_published(self):
        self.run_publication(bad_assets=True)

    def test_mutable_release_is_deleted_without_removing_tag(self):
        calls = self.run_publication(immutable=False)
        deletion = next(call for call in calls if call[:2] == ("release", "delete"))
        self.assertNotIn("--cleanup-tag", deletion)

    def test_unknown_immutability_attempts_cleanup(self):
        for failure in ("api", "json", "shape"):
            with self.subTest(failure=failure):
                calls = self.run_publication(read_failure=failure)
                self.assertTrue(
                    any(call[:2] == ("release", "delete") for call in calls)
                )

    def test_cleanup_failure_reports_remaining_public_release(self):
        self.run_publication(immutable=False, cleanup_failure=True)


if __name__ == "__main__":
    unittest.main()
