"""Restart-safe inventory handoff and bounded snapshot recovery."""
import os
import pwd
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from mocu_sysdata import fleet_transport as transport, report_delivery
from mocu_sysdata.contracts import decode, encode, now, timestamp
from test_issue4_pilot import combined

CONFIG = {"host_id": "pilot-01", "sender": "test@example.invalid", "recipient": "sink@example.invalid",
          "signer": "test", "encryption_key": "test", "require_split": True}


class InventoryRetryTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.queue = Path(directory)
        self.feedback = self.queue / "feedback.json"
        self.at = timestamp(now())
        self.bundle = report_delivery.bundle_for(combined(now()))
        self.sent = []
        self.success = False
        self.enterContext(patch.object(transport, "encrypted_message",
                                     side_effect=lambda report, _: report["report_id"].encode()))

    def send(self, bundle):
        def submit(raw, _):
            self.sent.append(raw.decode())
            return self.success

        with patch.object(transport, "now", return_value=self.stamp()):
            return transport.send_pending(CONFIG, self.queue, bundle, submit, refresh_path=self.feedback)

    def stamp(self):
        return self.at.strftime("%Y-%m-%dT%H:%M:%SZ")

    def state(self):
        return decode(self.queue.joinpath("queue.json").read_bytes())

    def test_recovers_after_three_failures_with_unchanged_new_operations(self):
        snapshot = self.bundle["snapshot"]
        identifier = snapshot["report_id"]
        for _ in range(3):
            self.assertFalse(self.send(self.bundle))  # Every call reopens the persisted queue.
        self.assertEqual(self.sent.count(identifier), 3)
        self.assertIsNone(self.state()["snapshot"])
        self.assertEqual(len(self.state()["pending"]), 1)
        self.success = True
        self.at += timedelta(minutes=59)
        next_bundle = report_delivery.bundle_for(combined(self.stamp()), snapshot)
        self.assertFalse(self.send(next_bundle))
        self.assertEqual(self.sent.count(identifier), 3)
        self.assertIn(next_bundle["operations"]["report_id"], self.sent)
        self.at += timedelta(minutes=1)
        self.assertTrue(self.send(next_bundle))
        self.assertEqual(self.state()["snapshot"]["id"], identifier)
        self.assertEqual(self.sent.count(identifier), 4)
        self.assertTrue(self.send(next_bundle))
        self.at += timedelta(days=4)
        accepted_snapshot = report_delivery.bundle_for(combined(self.stamp()), snapshot)
        self.assertTrue(self.send(accepted_snapshot))
        self.assertEqual(self.sent.count(identifier), 4)

    def test_attempt_limit_asks_collector_for_a_fresh_snapshot(self):
        snapshot = self.bundle["snapshot"]
        identifier = snapshot["report_id"]
        for _ in range(3):
            self.assertFalse(self.send(self.bundle))
        self.at += timedelta(hours=1)
        for _ in range(3):
            self.assertFalse(self.send(self.bundle))
        self.assertEqual(self.sent.count(identifier), transport.MAX_INVENTORY_ATTEMPTS)
        self.assertEqual(self.state()["pending"], [])
        self.assertEqual(self.state()["refresh"]["reason"], "attempts")
        self.success = True
        self.assertFalse(self.send(self.bundle))
        self.assertEqual(self.sent.count(identifier), transport.MAX_INVENTORY_ATTEMPTS)
        self.assert_refresh_and_publish(snapshot)

    def test_late_old_handoff_does_not_replace_newer_acknowledgement(self):
        older = self.bundle["snapshot"]["report_id"]
        for _ in range(3):
            self.assertFalse(self.send(self.bundle))
        self.at += timedelta(minutes=5)
        fresh = report_delivery.bundle_for(combined(self.stamp()), self.bundle["snapshot"], force=True)
        newer = fresh["snapshot"]["report_id"]
        self.success = True
        self.assertFalse(self.send(fresh))  # Earlier retry is still in backoff.
        self.assertEqual(self.state()["snapshot"]["id"], newer)
        self.at += timedelta(hours=1)
        self.assertTrue(self.send(fresh))
        self.assertEqual(self.state()["snapshot"]["id"], newer)
        self.assertEqual((self.sent.count(older), self.sent.count(newer)), (4, 1))

    def test_expired_pending_snapshot_requests_refresh_without_resending_old_id(self):
        snapshot = self.bundle["snapshot"]
        identifier = snapshot["report_id"]
        self.assertFalse(self.send(self.bundle))
        self.at += transport.ACCEPTANCE_AGE
        current = report_delivery.bundle_for(combined(self.stamp()), snapshot)
        self.assertEqual(current["snapshot"]["report_id"], identifier)
        self.success = True
        self.assertFalse(self.send(current))
        self.assertEqual(self.state()["refresh"]["reason"], "expired")
        self.assertEqual(self.sent.count(identifier), 1)
        self.assertIn(current["operations"]["report_id"], self.sent)
        self.assert_refresh_and_publish(snapshot)

    def test_migrates_an_old_enqueue_marker_without_assuming_success(self):
        identifier = self.bundle["snapshot"]["report_id"]
        self.assertFalse(self.send(self.bundle))
        old = self.state()
        legacy = {"route": old["route"], "last": old["last"], "snapshot": identifier, "pending": []}
        self.queue.joinpath("queue.json").write_bytes(encode(legacy))
        self.success = True
        self.assertTrue(self.send(self.bundle))
        self.assertEqual(self.state()["snapshot"]["id"], identifier)
        self.assertEqual(self.sent.count(identifier), 2)

    def assert_refresh_and_publish(self, old_snapshot):
        publisher = pwd.getpwuid(os.geteuid()).pw_name
        force = report_delivery.refresh_requested(self.feedback, publisher, old_snapshot)
        self.assertTrue(force)
        fresh = report_delivery.bundle_for(combined(self.stamp()), old_snapshot, force=force)
        self.assertNotEqual(fresh["snapshot"]["report_id"], old_snapshot["report_id"])
        self.assertTrue(self.send(fresh))
        self.assertFalse(report_delivery.refresh_requested(self.feedback, publisher, old_snapshot))
