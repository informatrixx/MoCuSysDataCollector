import os
import shutil
import stat
import subprocess
import tempfile
import unittest
import uuid
from datetime import timedelta
from email import policy
from email.parser import BytesParser
from pathlib import Path
from unittest.mock import patch

from mocu_sysdata import fleet, fleet_contract as contract, fleet_receiver as receiver, fleet_transport as transport
from mocu_sysdata import debian_advisories, fleet_sources, metrics, sampling
from mocu_sysdata.collectors import collect
from mocu_sysdata.contracts import decode, encode, now, timestamp

SOURCE_DIR = Path(__file__).resolve().parent.parent
PROFILE = decode((SOURCE_DIR / "examples/config.sandbox.json").read_bytes())
OPTIONS = {"sample_seconds": 0, "system": False, "services": {}, "interfaces": {}, "exports": {}}
CANARY = "fixture-secret-not-a-record"
TIME = "2026-12-01T04:30:00Z"


def report_at(at=TIME):
    legacy = collect(PROFILE)
    legacy.update(collected_at=at, report_id=str(uuid.uuid4()))
    return {
        "schema_version": 2, **{key: legacy[key] for key in ("host_id", "report_id", "collected_at", "environment")},
        "legacy": legacy, "modules": {name: contract.section() for name in contract.METRICS},
    }


def measured(report, module, alias, **values):
    row = contract.record(module, alias, "ok", "export", at=report["collected_at"], window=30, values=values)
    report["modules"][module] = contract.section([row])


class FleetContractTests(unittest.TestCase):
    def test_examples_and_versioned_schema_match_runtime(self):
        for name, validator in (("fleet.options.json", fleet.options_for),
                                ("fleet.transport.json", transport.config_for),
                                ("fleet.receiver.json", receiver.config_for)):
            validator(decode((SOURCE_DIR / "examples" / name).read_bytes()))
        self.assertEqual(contract.SCHEMA, decode((SOURCE_DIR / "docs/report-v2.schema.json").read_bytes()))
        contract.validate_report(report_at())

    def test_canaries_unknown_fields_wrong_types_and_no_implicit_source_paths(self):
        instant = timestamp(TIME)
        for module in contract.METRICS.keys() - set(contract.NATIVE):
            with self.subTest(module=module), tempfile.TemporaryDirectory() as directory:
                with patch.object(fleet, "EXPORT_ROOT", Path(directory)):
                    path = fleet.export_path(module, "fixture")
                    path.parent.mkdir()
                    fields = dict.fromkeys(contract.METRICS[module])
                    first = next(iter(fields))
                    fields[first] = {"credential": CANARY}
                    path.write_bytes(encode({"schema_version": 2, "observed_at": TIME, "window_seconds": 30,
                                             "values": fields, "extra": CANARY}))
                    row = fleet.export_record(module, "fixture", {"uid": os.geteuid(), "expected": {}}, instant)
                    self.assertEqual(row["status"], "error")
                    self.assertNotIn(CANARY.encode(), encode(row))

        changed = dict(OPTIONS)
        for alias, name in (("eth/0", "lo"), ("safe", "../environ")):
            changed["interfaces"] = {alias: name}
            self.assertRaises(ValueError, fleet.options_for, changed)
        with self.assertRaises(ValueError):
            contract.values_for("docker_engine", {"docker_version": "1.2.3+" + CANARY})

    def test_atomic_scalar_exports_distinguish_old_unsupported_and_invalid(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(fleet, "EXPORT_ROOT", Path(directory)):
            path = fleet.export_path("backups", "fixture")
            self.assertFalse(path.exists())
            path.parent.mkdir()
            spec = {"uid": os.geteuid(), "expected": {"interval_seconds": 86400}}
            payload = decode((SOURCE_DIR / "examples/fleet.backup-export.json").read_bytes())
            fleet.publish("backups", "fixture", payload)
            instant = timestamp(payload["observed_at"])
            row = fleet.export_record("backups", "fixture", spec, instant)
            self.assertEqual(row["values"]["size_bytes"], 1000000000)
            self.assertEqual(row["expected"]["interval_seconds"], 86400)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
            stale = fleet.export_record("backups", "fixture", spec, instant + timedelta(days=2))
            self.assertEqual(stale["status"], "stale")
            path.chmod(0o662)
            self.assertEqual(fleet.export_record("backups", "fixture", spec, instant)["status"], "error")
            path.unlink()
            target = Path(directory) / "raw"
            target.write_text(CANARY)
            path.symlink_to(target)
            self.assertEqual(fleet.export_record("backups", "fixture", spec, instant)["status"], "error")
            path.unlink()
            path.write_bytes(b"x" * (16 * 1024 + 1))
            self.assertEqual(fleet.export_record("backups", "fixture", spec, instant)["status"], "error")

    def test_mixed_config_and_actual_export(self):
        options = dict(OPTIONS)
        options["exports"] = {"docker_containers": {"svc-01": {"uid": os.geteuid(), "expected": {"runtime": "running"}}}}
        with tempfile.TemporaryDirectory() as directory, patch.object(fleet, "EXPORT_ROOT", Path(directory)):
            report = fleet.collect_v2(PROFILE, options)
            observed = report["modules"]["docker_containers"]["records"][0]
            self.assertEqual(observed["status"], "not_available")
            self.assertIsNone(observed["values"]["runtime"])
            export = fleet.export_path("docker_containers", "svc-01")
            export.parent.mkdir()
            fleet.publish("docker_containers", "svc-01", {"observed_at": now(), "window_seconds": 0,
                          "values": {"runtime": "restarting", "oom_killed": True, "restart_count": 8}})
            report = fleet.collect_v2(PROFILE, options)
            observed = report["modules"]["docker_containers"]["records"][0]
            self.assertEqual(observed["values"]["runtime"], "restarting")
            self.assertEqual(observed["expected"]["runtime"], "running")
            self.assertTrue(observed["values"]["oom_killed"])

    def test_report_budget_reproducible(self):
        result = report_at()
        for module, fields in contract.VALUE_SCHEMAS.items():
            values = {}
            for key, rule in fields["properties"].items():
                if "integer" in rule.get("type", []):
                    values[key] = rule["maximum"]
            result["modules"][module] = contract.section([
                contract.record(module, f"node-{index}", "ok", "export", at=TIME, values=values, expected=values)
                for index in range(16)
            ])
        fleet.trim(result)
        contract.validate_report(result)
        self.assertLessEqual(len(encode(result)), contract.MAX_REPORT)
        self.assertTrue(any(module["omitted"] for module in result["modules"].values()))

    def test_apt_expiry_and_untrusted_clock_distinct(self):
        report = report_at()
        report["legacy"]["apt"].update(status="ok", index_updated_at=TIME)
        evidence = {"indexes": [{"codename": "trixie-security", "date": TIME, "valid_until": TIME, "security": True}],
                    "unproven_installed_count": 2}
        with patch.object(fleet, "run_worker", return_value=[False]):
            record, = fleet.apt_records(report["legacy"], evidence, timestamp(TIME))
            self.assertEqual(record["issues"], ["clock"])
        with patch.object(fleet, "run_worker", return_value=[True]):
            record, = fleet.apt_records(report["legacy"], evidence, timestamp(TIME))
            self.assertEqual(record["status"], "stale")
            self.assertEqual(record["values"]["unproven_installed_count"], 2)

    def test_service_reader_only_requests_fixed_scalar_properties(self):
        calls = []
        def fixed(*args):
            calls.append(args)
            if args[0] == "call":
                return ["/org/freedesktop/systemd1/unit/example"]
            return ["failed"] if args[-1] == "ActiveState" else [0]
        with patch.object(metrics, "dbus", side_effect=fixed):
            row, = metrics.service_metrics({"svc-01": {"unit": "example.service", "active_state": "active"}})
        self.assertEqual(row["values"]["active_state"], "failed")
        self.assertNotIn(b"example.service", encode(row))
        self.assertTrue(all(call[0] in ("call", "get-property") for call in calls))
        self.assertNotIn("ExecStart", [call[-1] for call in calls])

    def test_interface_counter_reset_never_becomes_a_rate(self):
        old = {"rx_bytes": 100, "tx_bytes": 100}
        new = {"rx_bytes": 1, "tx_bytes": 130}
        with patch.object(metrics, "interface_snapshot", side_effect=[old, new]), (
            patch.object(metrics.time, "sleep")
        ), patch.object(metrics.time, "monotonic", side_effect=[0, 0, 2]):
            row, = metrics.interface_metrics({"nic-01": "lo"}, 2)
        self.assertEqual(row["status"], "partial")
        self.assertIsNone(row["values"]["rx_bytes_per_second"])
        self.assertEqual(row["values"]["tx_bytes_per_second"], 15)

    def test_sample_gaps_are_visible(self):
        values = contract.record("system", "system", "ok", "kernel", at=TIME, values={"cpu_busy_bp": 500})
        instants = [{"at": TIME, "cpu_bp": 500, "uptime": 1000, "interfaces": {}}]
        with patch.object(sampling, "read_samples", return_value=instants):
            rows, _ = sampling.summarize(None, timestamp(TIME), [values], [])
        self.assertEqual(rows[0]["status"], "partial")
        self.assertIn("incomplete", rows[0]["issues"])


class ReceiverTests(unittest.TestCase):
    def profile(self):
        config = decode((SOURCE_DIR / "examples/fleet.receiver.json").read_bytes())
        config["hosts"]["pilot-01"]["environment"] = "sandbox"
        return config

    def test_replay_future_duplicate_and_training_history(self):
        config = self.profile()
        instant = timestamp(TIME)
        old = report_at("2026-11-30T04:30:00Z")
        current = report_at()
        measured(old, "disk", "data", total_bytes=1000, available_bytes=250)
        measured(current, "disk", "data", total_bytes=1000, available_bytes=50)
        measured(current, "services", "svc-01", active_state="failed", exit_status=1)
        measured(current, "backups", "nightly", outcome="failure", last_success_at="2026-11-20T04:30:00Z")
        measured(current, "ports", "web", port=443, docker_published=True, binding="all")
        measured(current, "apt_indexes", "archive-01", security=True, clock_synchronized=True,
                 date=TIME, valid_until="2026-12-03T04:30:00Z")
        current["legacy"]["apt"].update(status="ok", index_updated_at=TIME, packages=[{
            "package": "fixture", "arch": "amd64", "installed": "1:2.0-1", "candidate": "2:1.0-1",
            "hold": True, "security_versions": ["2:1.0-1", "0:2.0-2"],
        }])
        current["modules"]["hardware"]["status"] = "unsupported"

        with tempfile.TemporaryDirectory() as temp, receiver.database(Path(temp)) as db:
            self.assertTrue(receiver.store(db, current, config, instant))
            self.assertTrue(receiver.store(db, old, config, instant))
            self.assertFalse(receiver.store(db, current, config, instant))
            for bad in ("2026-11-20T00:00:00Z", "2026-12-01T05:30:00Z"):
                self.assertRaises(ValueError, receiver.store, db, report_at(bad), config, instant)
            findings = receiver.assess(db, config, instant + timedelta(hours=37))["findings"]
        by_code = {row["code"]: row for row in findings}
        self.assertTrue({"filesystem_growth", "filesystem_pressure", "service_failed", "backup_failed",
                         "backup_overdue", "docker_port_unverified", "security_update", "unknown",
                         "report_missing"}.issubset(by_code))
        self.assertEqual(by_code["security_update"]["evidence"]["security_versions"], ["2:1.0-1"])
        self.assertEqual(by_code["filesystem_growth"]["uncertainty"], "partial_or_projected")

    def test_missing_and_stale_sources_never_produce_a_security_entwarnung(self):
        report = report_at()
        report["legacy"]["apt"]["status"] = "ok"
        report["modules"]["apt_indexes"]["status"] = "stale"
        finding = receiver.findings(report, [], "pilot-01", self.profile()["hosts"]["pilot-01"], timestamp(TIME))
        self.assertTrue(any(row["module"] == "apt" and row["code"] == "unknown" for row in finding))
        self.assertFalse(any(row["code"] == "security_update" for row in finding))

    def test_advisory_track_does_not_apply_base_policy_to_backports(self):
        report = report_at()
        report["legacy"]["os"]["version_id"] = "13"
        item = {"package": "fixture", "arch": "amd64", "installed": "1:2.0-1~bpo13+1", "candidate": None,
                "hold": False, "security_versions": []}
        report["legacy"]["apt"]["packages"] = [item]
        data = {"advisory": "DSA-123456-1", "fixed_version": "2:1.0-1"}
        self.assertEqual(list(debian_advisories.affected(report, {("13", "base", "amd64", "fixture"): [data]})), [])
        data["fixed_version"] += "~bpo13+2"
        result, = debian_advisories.affected(report, {("13", "backports", "amd64", "fixture"): [data]})
        self.assertEqual(result["track"], "backports")

    def test_support_timer_and_backup_rules_accept_only_measured_inputs(self):
        config = self.profile()["hosts"]["pilot-01"]
        report = report_at()
        earlier = report_at("2026-11-30T04:30:00Z")
        measured(earlier, "services", "timer", active_state="active", next_trigger_at="2026-12-01T04:00:00Z")
        measured(report, "services", "timer", active_state="active", last_trigger_at="2026-11-30T04:00:00Z")
        measured(report, "backups", "nightly", outcome="success", integrity="failure", last_success_at=TIME)
        measured(report, "debian_support", "debian", support_until="2027-01-01T00:00:00Z", restart_pending=True)
        findings = receiver.findings(report, [earlier], "pilot-01", config, timestamp(TIME))
        self.assertTrue({"timer_overdue", "backup_integrity_failed", "support_deadline", "restart_pending"}
                        .issubset({finding["code"] for finding in findings}))


class SafeSourceTests(unittest.TestCase):
    def test_docker_reads_only_scalar_cgroup_files(self):
        cgroup = {
            "memory.current": b"32\n", "memory.max": b"max\n", "pids.current": b"2\n",
            "pids.max": b"128\n", "cpu.stat": b"usage_usec 4\nthrottled_usec 2\n",
            "memory.events.local": b"oom_kill 3\n", "cpu.max": b"50000 100000\n",
        }
        def fixed(path, uid, limit):
            self.assertEqual(uid, 0)
            self.assertIn(path.name, cgroup)
            return cgroup[path.name]
        with patch.object(fleet_sources, "protected_file", side_effect=fixed):
            values = fleet_sources.docker_resources("a" * 64)
        self.assertEqual(values["memory_bytes"], 32)
        self.assertFalse(values["memory_limited"])
        self.assertEqual(values["oom_kills"], 3)
        self.assertEqual(values["cpu_usage_nsec"], 4000)
        self.assertNotIn("runtime", values)
        self.assertRaises(ValueError, fleet_sources.docker_resources, "../etc/shadow")

    def test_network_output_has_no_address_or_payload(self):
        target = {"name": "loopback-fixture.example.invalid", "port": 443}
        address = (2, 1, 6, "", ("127.0.0.1", 443))
        with patch.object(fleet_sources.socket, "getaddrinfo", return_value=[address]), patch.object(
            fleet_sources.socket, "socket",
        ) as connection:
            observed = fleet_sources.network_check(target)
        connection.return_value.__enter__.return_value.connect.assert_called_once_with(address[-1])
        self.assertTrue(observed["reachable"])
        self.assertNotIn(b"127.0.0.1", encode(observed))
        self.assertNotIn(target["name"].encode(), encode(observed))


@unittest.skipUnless(shutil.which("gpg"), "GnuPG unavailable")
class EncryptedTransportTests(unittest.TestCase):
    def test_real_sign_encrypt_decrypt_wrong_signer_and_cipher_only_queue(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "keys"
            home.mkdir(mode=0o700)
            command = ["/usr/bin/gpg", "--homedir", str(home), "--batch", "--pinentry-mode", "loopback",
                       "--passphrase", ""]

            def gpg(*args):
                return subprocess.run([*command, *args], stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, timeout=15, check=True).stdout

            def key(uid):
                gpg("--quick-generate-key", uid, "ed25519", "sign", "0")
                return next(row.split(":")[9] for row in gpg("--with-colons", "--list-keys", uid)
                            .decode().splitlines() if row.startswith("fpr:"))

            try:
                signer = key("Host <host@example.invalid>")
                recipient = key("Receiver <receiver@example.invalid>")
                gpg("--quick-add-key", recipient, "cv25519", "encr", "0")
                config = {
                    "host_id": "pilot-01", "sender": "host@example.invalid", "recipient": "receiver@example.invalid",
                    "signer": signer, "encryption_key": recipient, "gpg_home": str(home),
                }
                report = report_at(now())
                measured(report, "services", "canary-data", active_state="failed", exit_status=17)
                mime = transport.encrypted_message(report, config)
                self.assertNotIn(b"canary-data", mime)
                hosts = {"pilot-01": {"sender": config["sender"], "signer": signer}}
                self.assertEqual(transport.unpack(mime, str(home), config["recipient"], hosts), report)
                hosts["pilot-01"]["signer"] = recipient
                self.assertRaises(ValueError, transport.unpack, mime, str(home), config["recipient"], hosts)
                message = BytesParser(policy=policy.default).parsebytes(mime)
                attachment, = message.iter_attachments()
                attachment.set_payload("!$invalid!")
                self.assertRaises(ValueError, transport.unpack, message.as_bytes(), str(home), config["recipient"], hosts)
                queue = Path(directory) / "queue"
                self.assertFalse(transport.send_pending(config, queue, report, submit_mail=lambda *_: False))
                state = (queue / "queue.json").read_bytes()
                self.assertEqual(len(decode(state)["pending"]), 1)
                self.assertNotIn(b"canary-data", state)
                self.assertTrue(transport.send_pending(config, queue, report, submit_mail=lambda *_: True))
                self.assertFalse(decode((queue / "queue.json").read_bytes())["pending"])
            finally:
                subprocess.run(["/usr/bin/gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)
