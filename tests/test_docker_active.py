"""Automatic active Docker discovery without Docker API or identity exports."""
from pathlib import Path
from types import SimpleNamespace
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from mocu_sysdata import docker_inventory as producer, fleet_inventory, pilot_profile
from mocu_sysdata.contracts import encode, timestamp, validate
from mocu_sysdata.inventory_contract import DOCKER_SCOPE, check_docker_discovery


class ActiveDockerTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.cgroup = directory / "system.slice"
        self.cgroup.mkdir()
        (directory / "cgroup.controllers").touch()
        self.enterContext(patch.object(producer, "CGROUP", self.cgroup))
        self.enterContext(patch.object(producer, "protected_file", side_effect=lambda path, *_: path.read_bytes()))
        self.enterContext(patch.object(producer, "docker_resources", return_value={"memory_bytes": 64}))
        self.enterContext(patch.object(producer, "container_pids", return_value=[]))
        self.enterContext(patch.object(producer.subprocess, "run", return_value=SimpleNamespace(returncode=0)))

    def make_scope(self, secret, populated):
        scope = self.cgroup / f"docker-{secret * 64}.scope"
        scope.mkdir(exist_ok=True)
        (scope / "cgroup.events").write_bytes(f"populated {populated}\nfrozen 0\n".encode())

    def test_new_and_stopped_containers_and_closed_output(self):
        self.make_scope("a", 1)
        self.make_scope("b", 0)
        first = producer.snapshot(active_only=True)
        original = first["containers"][0]["alias"]
        self.assertEqual(first["coverage"], {"status": "complete", "active_count": 1})
        self.make_scope("b", 1)
        second = producer.snapshot(active_only=True)
        self.assertEqual(second["coverage"], {"status": "complete", "active_count": 2})
        self.assertIn(original, {row["alias"] for row in second["containers"]})
        validate(second, DOCKER_SCOPE)
        check_docker_discovery(second)
        self.assertNotIn(b"a" * 64, encode(second))
        self.assertNotIn(str(self.cgroup).encode(), encode(second))

        docker = {"status": "partial", "snapshot": second}
        report = {"inventory": {"docker": docker}, "modules": {"docker_containers": {"records": []}}}
        aliases = pilot_profile.docker_aliases(report, (), timestamp(second["observed_at"]))
        self.assertEqual(len(aliases), 2)
        state = pilot_profile.docker_state(report, original, timestamp(second["observed_at"]))
        self.assertEqual((state["resource_state"], state["runtime"], state["health"]),
                         ("populated_cgroup", "unknown", None))

        self.make_scope("a", 0)
        third = producer.snapshot(active_only=True)
        self.assertEqual(third["coverage"], {"status": "complete", "active_count": 1})
        self.assertNotIn(original, {row["alias"] for row in third["containers"]})

    def test_empty_unsupported_changed_and_limit(self):
        self.assertEqual(producer.snapshot(active_only=True)["coverage"]["status"], "unverified_empty")
        self.make_scope("a", 1)
        self.make_scope("b", 1)
        with patch.object(producer, "MAX_CONTAINERS", 1):
            self.assertEqual(producer.snapshot(active_only=True)["coverage"]["status"], "limit")

        before = producer.discover(active_only=True)
        after = dict(list(before.items())[:1])
        with patch.object(producer, "active_discovery", side_effect=[(before, "complete"), (after, "complete")]):
            changed = producer.snapshot(active_only=True)
            self.assertEqual(changed["coverage"], {"status": "changed", "active_count": 1})
            self.assertEqual(len(changed["containers"]), 1)
        (self.cgroup.parent / "cgroup.controllers").unlink()
        self.assertEqual(producer.snapshot(active_only=True)["coverage"]["status"], "unsupported")

    def test_active_export_rejects_bad_count_and_legacy_source(self):
        self.make_scope("a", 1)
        snapshot = producer.snapshot(active_only=True)
        now = timestamp(snapshot["observed_at"])
        with patch.object(fleet_inventory, "protected_file", return_value=encode(snapshot)) as read:
            self.assertEqual(fleet_inventory.docker_snapshot(now, all_active=True), ("partial", snapshot))
            self.assertEqual(read.call_args.args[0], fleet_inventory.DOCKER_ACTIVE_EXPORT)
        for invalid in (
            {**snapshot, "coverage": {"status": "complete", "active_count": 0}},
            {**snapshot, "discovery": "systemd_cgroup_v2"},
        ):
            with patch.object(fleet_inventory, "protected_file", return_value=encode(invalid)):
                self.assertEqual(fleet_inventory.docker_snapshot(now, all_active=True), ("error", None))
