# SPDX-License-Identifier: MIT
import os
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from aurora_fido import cli


class PreflightModprobeTest(unittest.TestCase):
    def test_preflight_falls_back_to_sbin_modprobe_when_not_on_path(self):
        exists_calls = []

        def fake_exists(path):
            exists_calls.append(path)
            if path == "/usr/sbin/modprobe":
                return True
            if path == "/dev/uhid":
                # Missing before modprobe, present after.
                return exists_calls.count("/dev/uhid") > 1
            return False

        run_calls = []

        def fake_run(cmd, **kwargs):
            run_calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(cli, "enclave_problems", return_value=[]), \
             mock.patch.object(cli.shutil, "which", return_value=None), \
             mock.patch.object(cli.os.path, "exists", side_effect=fake_exists), \
             mock.patch.object(cli.subprocess, "run", side_effect=fake_run):
            bad = cli.preflight("/usr/lib/aurora-fido/aurora-fido-seal")

        self.assertEqual(bad, [])
        self.assertEqual(run_calls[0], ["/usr/sbin/modprobe", "uhid"])
        self.assertEqual(run_calls[1], ["/usr/lib/aurora-fido/aurora-fido-seal", "check"])

    def test_preflight_reports_missing_uhid_without_crashing_when_modprobe_absent(self):
        with mock.patch.object(cli, "enclave_problems", return_value=[]), \
             mock.patch.object(cli.shutil, "which", return_value=None), \
             mock.patch.object(cli.os.path, "exists", return_value=False), \
             mock.patch.object(cli.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 0, "", "")):
            bad = cli.preflight("/usr/lib/aurora-fido/aurora-fido-seal")

        self.assertIn("/dev/uhid is missing (uhid module)", bad)


if __name__ == "__main__":
    unittest.main()
