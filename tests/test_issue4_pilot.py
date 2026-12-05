"""Regression coverage for issue #4 package and mount observations."""
import unittest
from unittest.mock import patch

from mocu_sysdata import fleet_inventory
from mocu_sysdata.contracts import encode
from mocu_sysdata import monitor_assessment, mount_observer
from mocu_sysdata.monitoring import MOUNT_KEYS, observation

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

    def test_mount_fault_needs_host_proof(self):
        calls = []
        policy = {"required": True, "min_available_bytes": 1, "warn_bp": 8500, "critical_bp": 9500, "min_free_inodes": 0}
        row = observation("system", "ok", MOUNT_KEYS, matches=True, same_mount=True,
                          read_only=True, measurement_scope="collector_namespace")
        monitor_assessment.mount_checks(lambda *args, **kwargs: calls.append(args), row, policy, [])
        self.assertEqual(calls, [])
        monitor_assessment.mount_checks(lambda *args, **kwargs: calls.append(args), row | {"measurement_scope": "host"},
                                        policy, [])
        self.assertIn(("mount_read_only", True), [call[:2] for call in calls])

    def test_mount_observer_refuses_a_distinct_mount_even_on_the_same_device(self):
        root = {"/": [("100", "8:1", "ext4", False)], "/mnt/data": [("101", "8:1", "ext4", True)]}
        different = root | {"/mnt/data": [("200", "8:1", "ext4", True)]}
        rows = {"data": {"path": "/mnt/data", "filesystem": "ext4"}}
        observation = {"alias": "data", "measurement_scope": "host", "read_only": True}
        with patch("mocu_sysdata.monitoring.mounts", return_value=[observation]), patch(
            "mocu_sysdata.mount_observer.open", create=True
        ) as comm:
            comm.return_value.__enter__.return_value.read.return_value = "systemd"
            with patch.object(mount_observer, "mount_entries", side_effect=[root, different, root, different]):
                self.assertEqual(mount_observer.observe(rows), [])
            with patch.object(mount_observer, "mount_entries", return_value=root):
                self.assertEqual(mount_observer.observe(rows), [observation])
