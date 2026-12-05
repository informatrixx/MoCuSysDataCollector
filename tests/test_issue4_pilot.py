"""Regression cases for public projections, scoped observations and split v3 delivery."""
from copy import deepcopy
from datetime import timedelta
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from mocu_sysdata import fleet, fleet_contract, fleet_inventory, fleet_receiver, fleet_transport, monitor_assessment
from mocu_sysdata import mount_observer, pilot_profile, report_delivery, sampling, storage_observer
from mocu_sysdata.apt_policy_export import read_policy
from mocu_sysdata.contracts import decode, encode, now, timestamp
from mocu_sysdata.monitoring import MOUNT_KEYS, observation
from test_fleet import SOURCE_DIR, measured, report_at

ROW = {"package": "public-tool", "arch": "amd64", "installed": "1.2-3",
       "source_package": "public-source", "source_version": "1.2-3"}
NODE = {"package": "nodejs", "arch": "amd64", "installed": "20.10.0-1nodesource1",
        "source_package": "nodejs", "source_version": "20.10.0-1nodesource1"}
DOCKER = {"status": "not_configured", "installed_components": [], "snapshot": None}


def package_key(row):
    return [row[key] for key in ("package", "arch", "installed", "source_package", "source_version")]


def package_row():
    return {**ROW, "public_origin": "debian", "archive_source_match": True, "archive_suites": ["trixie"]}


def combined(at, *, suppressed=0):
    report = report_at(at)
    report.update(schema_version=3, inventory={"docker": deepcopy(DOCKER), "packages": {
        "status": "partial" if suppressed else "ok", "observed_at": at, "count": 1, "entries": [package_row()],
        "coverage": {"policy": "public-archives-v1", "installed": 1 + suppressed, "suppressed": suppressed},
    }})
    return report


class PilotTests(unittest.TestCase):
    def test_inventory_withholds_private_tuples_and_unproven_docker_versions(self):
        rows = [ROW, NODE, {**ROW, "package": "private-canary", "installed": "1.0+local-canary"},
                {**ROW, "package": "containerd", "source_version": "1.0+private-canary"}]
        with patch.object(fleet_inventory, "run_worker", side_effect=[rows, [package_key(NODE)]]), patch.object(
            fleet_inventory, "docker_snapshot", return_value=("not_available", None)
        ):
            inventory = fleet_inventory.collect_inventory(
                True, True, [package_key(ROW) + [["trixie"]]], nodesource=True, docker_roles=["pilot"]
            )
        raw = encode(inventory)
        self.assertNotIn(b"canary", raw)
        self.assertNotIn(b"containerd", raw)
        packages = inventory["packages"]
        self.assertEqual(packages["coverage"], {"policy": "public-archives-v1", "installed": 4, "suppressed": 2})
        self.assertEqual([row["public_origin"] for row in packages["entries"]], ["debian", "nodesource"])
        self.assertEqual(fleet_inventory.approved_packages([NODE], [], []), [])

    def test_split_profile_rejects_raw_cron_and_broad_apt_configuration(self):
        options = decode((SOURCE_DIR / "examples/fleet.pilot.options.json").read_bytes())
        options["monitoring"]["cron"] = {"system": {"kind": "system"}}
        with self.assertRaisesRegex(ValueError, "pilot_cron_export_required"):
            fleet.options_for(options)
        options["monitoring"]["cron"] = {}
        options["legacy_apt_view"] = True
        with self.assertRaises(ValueError):
            fleet.options_for(options)

    def test_snapshot_reference_orders_separate_timelines_and_preserves_privacy_gap(self):
        instant = timestamp(now())
        at = instant.strftime("%Y-%m-%dT%H:%M:%SZ")
        original = report_delivery.bundle_for(combined(at, suppressed=2))
        snapshot = original["snapshot"]
        next_instant = instant + timedelta(days=1)
        next_at = next_instant.strftime("%Y-%m-%dT%H:%M:%SZ")
        next_day = report_delivery.bundle_for(combined(next_at, suppressed=2), snapshot)
        self.assertEqual(next_day["snapshot"], snapshot)
        self.assertNotEqual(report_delivery.bundle_for(combined(next_at, suppressed=1), snapshot)["snapshot"], snapshot)
        self.assertNotEqual(report_delivery.bundle_for(combined(next_at, suppressed=2), snapshot, force=True)["snapshot"], snapshot)
        config = decode((SOURCE_DIR / "examples/fleet.receiver.json").read_bytes())
        config["hosts"]["pilot-01"].update(environment="sandbox", require_split=True)
        config = fleet_receiver.config_for(config)
        with TemporaryDirectory() as directory, fleet_receiver.database(Path(directory)) as db:
            self.assertTrue(fleet_receiver.store(db, next_day["operations"], config, next_instant))
            self.assertEqual(fleet_receiver.latest_report(db, "pilot-01", next_instant)["inventory_reference_status"], "missing")
            self.assertTrue(fleet_receiver.store(db, snapshot, config, next_instant))
            self.assertFalse(fleet_receiver.store(db, snapshot, config, next_instant))
            self.assertTrue(fleet_receiver.store(db, original["operations"], config, next_instant))
            resolved = fleet_receiver.latest_report(db, "pilot-01", next_instant)
            self.assertEqual(resolved["report_id"], next_day["operations"]["report_id"])
            self.assertEqual(resolved["inventory"]["packages"]["coverage"]["installed"], 3)
            self.assertEqual(fleet_receiver.debian_tracker.evaluate(resolved, None)["package_count"], 3)
            self.assertEqual(fleet_receiver.latest_report(db, "pilot-01", instant + timedelta(days=7))[
                "inventory_reference_status"], "stale")
            with self.assertRaisesRegex(ValueError, "receiver_split_required"):
                fleet_receiver.store(db, combined(next_at), config, next_instant)
            with self.assertRaisesRegex(ValueError, "report_stale_future_or_unknown"):
                fleet_receiver.store(db, snapshot, config, instant + timedelta(days=4))

    def test_split_budgets_and_queue_retry_with_cipher_only(self):
        bundle = report_delivery.bundle_for(combined(now()))
        operations, snapshot = report_delivery.read_bundle(bundle)
        for document, limit in ((operations, report_delivery.MAX_OPERATIONS_REPORT),
                                (snapshot, fleet_contract.report_limit(3))):
            fleet_contract.validate_report(document, limit - 1)
            fleet_contract.validate_report(document, limit)
            with self.assertRaisesRegex(ValueError, "report_budget"):
                fleet_contract.validate_report(document, limit + 1)
        invalid = deepcopy(operations) | {"schema_version": 10}
        with self.assertRaisesRegex(ValueError, "schema_version"):
            fleet_contract.validate_report(invalid)
        config = {"host_id": "pilot-01", "sender": "test@example.invalid", "recipient": "sink@example.invalid",
                  "signer": "test", "encryption_key": "test", "require_split": True}
        with TemporaryDirectory() as directory, patch.object(fleet_transport, "encrypted_message",
                                                               side_effect=[b"opaque-inventory", b"opaque-operations"]):
            queue = Path(directory)
            self.assertFalse(fleet_transport.send_pending(config, queue, bundle, lambda *_: False))
            pending = queue.joinpath("queue.json").read_bytes()
            self.assertNotIn(b"public-tool", pending)
            self.assertEqual(len(decode(pending)["pending"]), 2)
            accepted = []
            self.assertTrue(fleet_transport.send_pending(config, queue, bundle, lambda raw, _: accepted.append(raw) is None))
            self.assertEqual(accepted, [b"opaque-inventory", b"opaque-operations"])
            self.assertTrue(fleet_transport.send_pending(config, queue, bundle, lambda *_: self.fail("duplicate sent")))

    def test_queue_and_mime_enforce_raw_byte_caps(self):
        with TemporaryDirectory() as directory:
            queue = Path(directory)
            path = queue / "queue.json"
            base = encode({"route": "fixture", "last": None, "pending": []})
            limit = fleet_transport.MAX_QUEUE_BYTES
            for size in (limit - 1, limit, limit + 1):
                path.write_bytes(base + b" " * (size - len(base)))
                if size > limit:
                    with self.assertRaisesRegex(ValueError, "file_size"):
                        fleet_transport.read_queue(queue, "fixture", timestamp(now()))
                else:
                    self.assertEqual(fleet_transport.read_queue(queue, "fixture", timestamp(now()))["pending"], [])

        limit = fleet_transport.MAX_INVENTORY_MIME
        for size in (limit - 1, limit, limit + 1):
            error = "message_budget" if size > limit else "message_shape"
            with self.assertRaisesRegex(ValueError, error):
                fleet_transport.unpack(b" " * size, "/unused", "fixture@example.invalid", {})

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

    def test_policy_requires_matching_refresh_and_public_candidate(self):
        at = now()
        apt = {"index_evidence_status": "ok", "index_updated_at": at}
        generation = {"device": 1, "inode": 2, "changed_ns": 3, "size": 4}
        document = {"schema_version": 2, "generation": generation, "observed_at": at, "index_updated_at": at, "installed_count": 1,
                    "evaluated_count": 1, "omitted": 0, "candidates": []}
        packages = combined(at)["inventory"]["packages"]
        with patch("mocu_sysdata.apt_policy_export.protected_file", side_effect=lambda *args: encode(document)), patch(
            "mocu_sysdata.apt_policy_export.dpkg_generation", return_value=generation
        ):
            spec = {"path": "/approved", "uid": 1001}
            self.assertEqual(read_policy(spec, apt, packages, [], timestamp(at), collected_generation=generation)["status"], "ok")
            self.assertEqual(read_policy(spec, apt | {"index_updated_at": None}, packages, [],
                                         timestamp(at), collected_generation=generation)["status"], "not_available")
            document["candidates"] = [{
                "package": "public-tool", "arch": "amd64", "installed": "1.2-3", "candidate": "1.2-4",
                "candidate_source": "public-source", "candidate_source_version": "1.2-4",
                "candidate_security": True, "candidate_suites": ["trixie-security"],
                "held": True, "priority": 900, "plan": "unknown",
            }]
            filtered = read_policy(spec, apt, packages, [], timestamp(at), collected_generation=generation)
            self.assertEqual((filtered["status"], filtered["candidates"]), ("partial", []))
            proof = [("public-tool", "amd64", "1.2-4", "public-source", "1.2-4", True, ["trixie-security"])]
            accepted = read_policy(spec, apt, packages, proof, timestamp(at), collected_generation=generation)
            self.assertEqual(accepted["status"], "ok")
            self.assertTrue(accepted["candidates"][0]["held"])

    def test_docker_cgroup_discovery_does_not_assert_runtime_health(self):
        at = now()
        report = combined(at)
        report["inventory"]["docker"] = {"status": "partial", "snapshot": {
            "discovery": "approved_cgroup_v2", "observed_at": at,
            "containers": [{"alias": "web", "state": "populated_cgroup"}],
        }}
        docker = pilot_profile.docker_state(report, "web", timestamp(at))
        self.assertEqual((docker["resource_state"], docker["runtime"], docker["health"]), ("populated_cgroup", "unknown", None))
        measured(report, "docker_containers", "web", runtime="stopped", oom_killed=True, restart_count=2)
        self.assertEqual(pilot_profile.docker_state(report, "web", timestamp(at))["runtime"], "conflicting_observations")
        report["inventory"]["docker"]["snapshot"]["containers"][0]["state"] = "not_visible"
        self.assertEqual(pilot_profile.docker_state(report, "web", timestamp(at))["runtime"], "stopped")
        self.assertEqual(pilot_profile.docker_state(report, "web", timestamp(at) + timedelta(days=2))["runtime"], "unknown")

    def test_storage_sizes_ignore_link_target_and_bound_traversal(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            approved = root / "approved"
            approved.mkdir()
            outside = root / "private"
            outside.write_bytes(b"synthetic-content" * 3000)
            inside = approved / "file"
            inside.write_bytes(b"1" * 8192)
            (approved / "private-canary").symlink_to(outside)
            os.link(inside, approved / "hardlink")
            expected = (approved.stat().st_blocks + inside.stat().st_blocks) * 512
            self.assertEqual(storage_observer.allocated_bytes(str(approved)), expected)
            with self.assertRaisesRegex(ValueError, "storage_budget"):
                storage_observer.allocated_bytes(str(approved), max_entries=1)

    def test_sampling_checks_clock_and_counter_reset(self):
        instant = timestamp(now())
        older = instant - timedelta(seconds=900)
        row = {"at": older.strftime("%Y-%m-%dT%H:%M:%SZ"), "boot": "current", "uptime": 901}
        self.assertEqual(sampling.clock_segment([row], "current", 1801, instant), ([row], False))
        self.assertEqual(sampling.clock_segment([row], "current", 902, instant), ([], True))
        stats = sampling.counter_window([(older, "current", {"oom": 5}), (instant, "current", {"oom": 2})], ("oom",))
        self.assertEqual(stats, {"samples": 1, "window_seconds": None, "counter_reset": True, "oom_delta": None})
