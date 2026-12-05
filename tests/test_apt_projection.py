"""Regression coverage for isolated APT decompression and dpkg selection."""
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from mocu_sysdata import debian_apt, fleet_inventory


class AptProjectionTests(unittest.TestCase):
    def test_isolated_apt_index_reader_and_dpkg_projection(self):
        with TemporaryDirectory() as directory:
            index = Path(directory) / "Packages"
            payload = b"Package: public-tool\nDescription: repository metadata\n\n"
            index.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            with patch("mocu_sysdata.debian_apt.subprocess.Popen", wraps=debian_apt.subprocess.Popen) as start:
                self.assertTrue(debian_apt.matches_index(index, len(payload), digest))
                arguments = start.call_args.kwargs
                self.assertEqual(arguments["env"]["APT_CONFIG"], f"/proc/self/fd/{arguments['pass_fds'][0]}")
            raw = b"hold\tinstalled\tpublic-tool\tamd64\t1.2-3\tpublic-source\t1.2-3\n"
            projected = fleet_inventory.parse_packages(raw, include_selection=True)
            with patch.object(fleet_inventory, "read_packages", return_value=projected):
                with debian_apt.projected_dpkg_status(directory) as (path, tuples):
                    status = Path(path).read_bytes()
                    self.assertIn(b"Status: hold ok installed", status)
                    self.assertEqual(Path(path).stat().st_mode & 0o777, 0o600)
                    self.assertEqual(tuples, {("public-tool", "amd64"): ("public-source", "1.2-3")})
