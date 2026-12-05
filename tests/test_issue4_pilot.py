"""Regression coverage for issue #4 package inventory."""
import unittest
from unittest.mock import patch

from mocu_sysdata import fleet_inventory
from mocu_sysdata.contracts import encode

ROW = {"package": "public-tool", "arch": "amd64", "installed": "1.2-3",
       "source_package": "public-source", "source_version": "1.2-3"}
NODE = {"package": "nodejs", "arch": "amd64", "installed": "20.10.0-1nodesource1",
        "source_package": "nodejs", "source_version": "20.10.0-1nodesource1"}
DOCKER = {"status": "not_configured", "installed_components": [], "snapshot": None}


def package_key(row):
    return [row[key] for key in ("package", "arch", "installed", "source_package", "source_version")]


class PilotTests(unittest.TestCase):
    def test_inventory_withholds_private_tuples_and_unproven_docker_versions(self):
        rows = [ROW, NODE, {**ROW, "package": "private-canary", "installed": "1.0+local-canary"},
                {**ROW, "package": "containerd", "source_version": "1.0+private-canary"}]
        with patch.object(fleet_inventory, "run_worker", side_effect=[rows, [package_key(NODE)]]), patch.object(
            fleet_inventory, "docker_snapshot", return_value=("not_available", None)
        ):
            inventory = fleet_inventory.collect_inventory(
                True, True, [package_key(ROW) + [["trixie"]]], nodesource=True
            )
        raw = encode(inventory)
        self.assertNotIn(b"canary", raw)
        self.assertNotIn(b"containerd", raw)
        packages = inventory["packages"]
        self.assertEqual(packages["coverage"], {"policy": "public-archives-v1", "installed": 4, "suppressed": 2})
        self.assertEqual([row["public_origin"] for row in packages["entries"]], ["debian", "nodesource"])
        self.assertEqual(fleet_inventory.approved_packages([NODE], [], []), [])
