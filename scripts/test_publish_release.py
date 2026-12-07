#!/usr/bin/env python3
# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0
"""No release mutation is admitted when immutability cannot be established."""

import os
import subprocess
import unittest
from unittest.mock import patch

import publish_release as publish


class PublishTests(unittest.TestCase):
    def test_disabled_or_unknown_immutability_has_no_release_side_effect(self):
        for result in ('{"enabled":false}', "{}"):
            with (
                self.subTest(result=result),
                patch.dict(
                    os.environ,
                    {
                        "RELEASE_TAG": "v1.0.0",
                        "ORI_RELEASE_PROTECTION_READ_TOKEN": "test-read-token",
                    },
                    clear=True,
                ),
                patch.object(publish, "verify"),
                patch.object(publish.subprocess, "check_output", return_value=result),
                patch.object(
                    publish,
                    "gh",
                    side_effect=AssertionError(
                        "release mutation attempted before admission"
                    ),
                ) as gh,
            ):
                with self.assertRaisesRegex(ValueError, "nothing published"):
                    publish.main()
                gh.assert_not_called()

    def test_read_failure_has_no_release_side_effect(self):
        with (
            patch.dict(
                os.environ,
                {
                    "RELEASE_TAG": "v1.0.0",
                    "ORI_RELEASE_PROTECTION_READ_TOKEN": "test-read-token",
                },
                clear=True,
            ),
            patch.object(publish, "verify"),
            patch.object(
                publish.subprocess,
                "check_output",
                side_effect=subprocess.CalledProcessError(1, "gh"),
            ),
            patch.object(
                publish,
                "gh",
                side_effect=AssertionError(
                    "release mutation attempted before admission"
                ),
            ) as gh,
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                publish.main()
            gh.assert_not_called()


if __name__ == "__main__":
    unittest.main()
