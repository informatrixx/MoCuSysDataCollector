import os
import io
import time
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
from types import SimpleNamespace
from unittest.mock import patch

from mocu_sysdata import fleet, fleet_contract as contract, fleet_receiver as receiver, fleet_transport as transport
from mocu_sysdata import (
    debian_advisories, debian_apt, debian_tracker, docker_inventory, fleet_inventory, fleet_sources, metrics, sampling,
)
from mocu_sysdata.collectors import collect
from mocu_sysdata.contracts import decode, encode, now, protected_file, timestamp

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


def measured(report, module, alias, *, at=None, expected=None, **values):
    source = {"apt_indexes": "apt", "services": "systemd"}.get(
        module, "kernel" if module in contract.NATIVE else "export",
    )
    row = contract.record(module, alias, "ok", source, at=at or report["collected_at"],
                          window=30, values=values, expected=expected)
    report["modules"][module] = contract.section([row])


class FleetContractTests(unittest.TestCase):
    def test_examples_and_versioned_schema_match_runtime(self):
        for name, validator in (("fleet.options.json", fleet.options_for),
                                ("fleet.monitoring.options.json", fleet.options_for),
                                ("fleet.pilot.options.json", fleet.options_for),
                                ("fleet.transport.json", transport.config_for),
                                ("fleet.receiver.json", receiver.config_for),
                                ("fleet.monitoring.receiver.json", receiver.config_for),
                                ("fleet.pilot.receiver.json", receiver.config_for)):
            validator(decode((SOURCE_DIR / "examples" / name).read_bytes()))
        self.assertEqual(contract.SCHEMA, decode((SOURCE_DIR / "docs/report-v2.schema.json").read_bytes()))
        inventory_schema = decode((SOURCE_DIR / "docs/report-v3.schema.json").read_bytes())
        for field in ("legacy", "modules"):
            self.assertEqual(inventory_schema["properties"][field],
                             {"$ref": f"report-v2.schema.json#/properties/{field}"})
            inventory_schema["properties"][field] = contract.SCHEMA["properties"][field]
        self.assertEqual(contract.report_schema(3), inventory_schema)
        contract.validate_report(report_at())

    def test_inventory_preserves_all_installed_versions_and_multiarch(self):
        source = (b"installed\texample\tamd64\t2:1.0-1~vendor2\tproduct\t2:1.0-1\n"
                  b"installed\texample\ti386\t2:1.0-1~vendor2\tproduct\t2:1.0-1\n")
        data = source + b"config-files\tremoved\tall\t1.0\tremoved\t1.0\n"
        packages = fleet_inventory.parse_packages(data)
        self.assertEqual([(row["package"], row["arch"], row["installed"]) for row in packages], [
            ("example", "amd64", "2:1.0-1~vendor2"), ("example", "i386", "2:1.0-1~vendor2"),
        ])
        self.assertEqual([(row["source_package"], row["source_version"]) for row in packages],
                         [("product", "2:1.0-1"), ("product", "2:1.0-1")])
        self.assertRaises(ValueError, fleet_inventory.parse_packages, source + source)
        self.assertRaises(ValueError, fleet_inventory.parse_packages,
                          b"installed\texample\tamd64\t1.0 https://token.example.invalid\texample\t1.0\n")

    def test_inventory_limit_rejects_incomplete_count_and_duplicate_package(self):
        report = report_at()
        package = {"package": "fixture", "arch": "amd64", "installed": "1.0-1"}
        report.update(schema_version=3, inventory={
            "packages": {"status": "ok", "observed_at": TIME, "count": 2, "entries": [package]},
            "docker": {"status": "not_configured", "installed_components": [], "snapshot": None},
        })
        self.assertRaises(ValueError, contract.validate_report, report)
        report["inventory"]["packages"]["entries"].append(dict(package))
        self.assertRaises(ValueError, contract.validate_report, report)
        report["inventory"]["packages"]["entries"][1]["arch"] = "i386"
        contract.validate_report(report)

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
            record, coverage = fleet.apt_records(report["legacy"], evidence, timestamp(TIME))
            self.assertEqual(record["issues"], ["clock"])
            self.assertEqual(coverage["status"], "partial")
        with patch.object(fleet, "run_worker", return_value=[True]):
            record, coverage = fleet.apt_records(report["legacy"], evidence, timestamp(TIME))
            self.assertEqual(record["status"], "stale")
            self.assertEqual(record["values"]["unproven_installed_count"], 2)

    def test_isolated_apt_view_uses_approved_archives_and_excludes_legacy_view(self):
        opts = fleet.options_for({**OPTIONS, "debian_archive_view": True})
        with self.assertRaises(ValueError):
            fleet.options_for({**opts, "legacy_apt_view": True})
        source_list = debian_apt.debian_archive_sources(["trixie-security", "trixie", "trixie"])
        lines = source_list.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(all(f"signed-by={debian_apt.KEYRING}" in line for line in lines))
        self.assertIn("https://deb.debian.org/debian trixie ", source_list)
        self.assertIn("https://security.debian.org/debian-security trixie-security ", source_list)
        with self.assertRaises(ValueError):
            debian_apt.debian_archive_sources(["trixie\ndeb https://private.example.invalid"])
        with patch.object(fleet, "collect", return_value=(report_at()["legacy"], {})) as collect_runner:
            cfg = {**PROFILE, "apt_codenames": ["trixie", "trixie-security"]}
            fleet.collect_v2(cfg, opts)
        collect_runner.assert_called_once_with(cfg, apt_details=True, official_apt_only=True, apt_source_matches=False)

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

    def test_system_pressure_preserves_measured_values_and_omits_cpu_full(self):
        readings = {
            "/proc/loadavg": "0.00 0.00 0.00 1/2 3\n",
            "/proc/uptime": "600.00 800.00\n",
            "/proc/meminfo": "MemTotal: 2048 kB\nMemAvailable: 1000 kB\n",
            "/proc/vmstat": "oom_kill 0\n",
            "/proc/pressure/cpu": "some avg10=1.25 avg60=0.00 avg300=0.00 total=42\n"
                                  "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
            "/proc/pressure/memory": "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
            "/proc/pressure/io": "full avg10=0.10 avg60=0.00 avg300=0.00 total=3\n",
        }
        with patch.object(metrics, "read_text", side_effect=lambda path, *_: readings[path]), patch.object(
            metrics.os, "sysconf", return_value=2,
        ):
            row, = metrics.system_metrics(0)
        self.assertEqual(row["status"], "ok")
        self.assertIsNone(row["values"]["cpu_full_pressure_bp"])
        self.assertEqual(row["values"]["cpu_some_pressure_bp"], 125)
        self.assertEqual(row["values"]["memory_full_pressure_bp"], 0)
        self.assertEqual(row["values"]["io_full_pressure_bp"], 10)

    def test_sample_gaps_are_visible(self):
        values = contract.record("system", "system", "ok", "kernel", at=TIME, values={"cpu_busy_bp": 500})
        instants = [{"at": TIME, "cpu_bp": 500, "uptime": 1000, "interfaces": {}}]
        with patch.object(sampling, "read_samples", return_value=instants):
            rows, _ = sampling.summarize(None, timestamp(TIME), [values], [])
        self.assertEqual(rows[0]["status"], "partial")
        self.assertIn("incomplete", rows[0]["issues"])

    def test_cpu_coverage_uses_valid_values_and_reports_resets(self):
        instant = timestamp(TIME)
        for scenario, valid, reset in (("one", 1, False), ("all", 96, False), ("none", 0, False),
                                       ("reset", 96, True)):
            with self.subTest(scenario=scenario):
                samples = [
                    {"at": stamp(instant - timedelta(minutes=15 * (95 - index))),
                     "cpu_bp": index if index < valid else None,
                     "uptime": index if not reset or index < 95 else 0, "interfaces": {}}
                    for index in range(96)
                ]
                current = contract.record("system", "system", "ok", "kernel", at=TIME, window=2,
                                          values={"cpu_busy_bp": 500})
                with patch.object(sampling, "read_samples", return_value=samples):
                    rows, _ = sampling.summarize(None, instant, [current], [])
                current, = rows
                self.assertEqual(current["values"]["cpu_samples"], valid)
                self.assertEqual("incomplete" in current["issues"], valid < 96)
                self.assertEqual("counter_reset" in current["issues"], reset)
                self.assertEqual(current["status"], "partial" if valid < 96 or reset else "ok")
                self.assertEqual(current["window_seconds"], 900 * (valid - 1) if valid else 2)
                self.assertEqual(current["values"]["cpu_mean_bp"], round((valid - 1) / 2) if valid else None)


def stamp(instant):
    return instant.strftime("%Y-%m-%dT%H:%M:%SZ")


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
                 date=TIME, valid_until="2026-12-03T04:30:00Z", unproven_installed_count=0)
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

    def test_missing_expected_runtime_reported_without_inventing_drift(self):
        instant = timestamp(TIME)
        with tempfile.TemporaryDirectory() as directory, patch.object(fleet, "EXPORT_ROOT", Path(directory)):
            module, alias = "docker_containers", "svc-01"
            fleet.export_path(module, alias).parent.mkdir()
            spec = {"uid": os.geteuid(), "expected": {"runtime": "running"}}
            report = report_at()
            for value, expected_status, expected_code in (
                (None, "partial", "unknown"), ("running", "ok", None), ("stopped", "ok", "settings_drift"),
            ):
                with self.subTest(runtime=value):
                    fleet.publish(module, alias, {"observed_at": TIME, "window_seconds": 0,
                                                 "values": {"memory_bytes": 32, "runtime": value}})
                    row = fleet.export_record(module, alias, spec, instant)
                    self.assertEqual(row["status"], expected_status)
                    self.assertEqual(row["values"]["runtime"], value)
                    # Previously collected v2 payloads can still report incomplete rows as ok.
                    row["status"] = "ok"
                    report["modules"][module] = contract.section([row])
                    matches = [item for item in receiver.findings(
                        report, [], "pilot-01", self.profile()["hosts"]["pilot-01"], instant,
                    ) if item["alias"] == alias]
                    self.assertEqual([item["code"] for item in matches], [expected_code] if expected_code else [])
                    if value is None:
                        self.assertEqual(matches[0]["evidence"]["missing_fields"], ["runtime"])

    def test_apt_newer_versions_with_independent_coverage_and_truncation(self):
        instant = timestamp(TIME)
        evidence = {"indexes": [{"codename": "trixie-security", "date": TIME, "security": True,
                                 "valid_until": "2026-12-03T04:30:00Z"}], "unproven_installed_count": 1}
        report = report_at()
        apt = report["legacy"]["apt"]
        row = {"package": "fixture", "arch": "amd64", "installed": None, "candidate": "2.0",
               "security_versions": ["2.0"], "hold": False}
        apt.update(status="ok", index_updated_at=TIME, packages=[row])
        with patch.object(fleet, "run_worker", return_value=[True]):
            records = fleet.apt_records(report["legacy"], evidence, instant)
        report["modules"]["apt_indexes"] = contract.section(records)
        self.assertEqual(report["modules"]["apt_indexes"]["status"], "partial")
        for installed, versions, truncated, expected_versions in (
            (None, ["2.0"], False, []),
            ("1:2.0-1", ["0:9.0-9", "1:2.0-1", "2:1.0-1"], False, ["2:1.0-1"]),
            ("1:2.0-1", ["0:9.0-9", "1:2.0-1"], True, []),
        ):
            with self.subTest(installed=installed, truncated=truncated):
                row.update(installed=installed, security_versions=versions)
                apt["truncated"] = truncated
                findings = receiver.findings(report, [], "pilot-01", self.profile()["hosts"]["pilot-01"], instant)
                gap, = [item for item in findings if item["module"] == "apt" and item["code"] == "unknown"]
                self.assertTrue(gap["evidence"]["updated_index_evidence"])
                self.assertEqual(gap["evidence"]["unproven_installed_count"], 1)
                self.assertEqual(gap["evidence"]["rows_without_verified_installed"], int(installed is None))
                updates = [item for item in findings if item["code"] == "security_update"]
                self.assertEqual([version for item in updates for version in item["evidence"]["security_versions"]],
                                 expected_versions)
        apt.update(packages=[], truncated=True)
        measured(report, "apt_indexes", "archive-01", security=True, clock_synchronized=True, date=TIME,
                 valid_until="2026-12-03T04:30:00Z", unproven_installed_count=0)
        findings = receiver.findings(report, [], "pilot-01", self.profile()["hosts"]["pilot-01"], instant)
        self.assertTrue(any(item["evidence"].get("packages_truncated") is True for item in findings))

    def test_export_freshness_reassessed_and_findings_keep_the_observed_time(self):
        instant = timestamp(TIME)
        observed_at = stamp(instant - timedelta(hours=35))
        report = report_at()
        measured(report, "hardening", "ssh-01", at=observed_at, ssh_password_login=True,
                 expected={"ssh_password_login": False})
        policy = self.profile()["hosts"]["pilot-01"]
        fresh, = receiver.findings(report, [], "pilot-01", policy, instant)
        self.assertEqual(fresh["uncertainty"], "observed")
        self.assertEqual(fresh["observed_at"], observed_at)
        findings = receiver.findings(report, [], "pilot-01", policy, instant + timedelta(hours=2))
        self.assertEqual({item["code"] for item in findings}, {"settings_drift", "unknown"})
        self.assertTrue(all(item["observed_at"] == observed_at and item["window_seconds"] == 30
                            and item["uncertainty"] == "partial_or_projected" for item in findings))

    def test_expired_archive_blocks_unattributed_apt_candidates(self):
        collected = timestamp(TIME)
        assessed = collected + timedelta(hours=2)
        profile = self.profile()["hosts"]["pilot-01"]
        for scenario, date, valid_until in (
            ("valid_until", TIME, stamp(collected + timedelta(hours=1))),
            ("security_date", stamp(collected - timedelta(hours=47)), stamp(collected + timedelta(hours=24))),
        ):
            with self.subTest(scenario=scenario):
                report = report_at()
                report["legacy"]["apt"].update(status="ok", index_updated_at=TIME, packages=[{
                    "package": "fixture", "arch": "amd64", "installed": "1.0", "candidate": "2.0",
                    "security_versions": ["2.0"], "hold": False,
                }])
                evidence = {"unproven_installed_count": 0, "indexes": [
                    {"codename": "trixie-security", "date": date, "valid_until": valid_until, "security": True},
                    {"codename": "trixie-security", "date": TIME,
                     "valid_until": stamp(collected + timedelta(hours=24)), "security": True},
                ]}
                with patch.object(fleet, "run_worker", return_value=[True]):
                    records = fleet.apt_records(report["legacy"], evidence, collected)
                self.assertEqual([row["status"] for row in records], ["ok", "ok"])
                report["modules"]["apt_indexes"] = contract.section(records)
                before, = receiver.findings(report, [], "pilot-01", profile, collected)
                self.assertEqual(before["code"], "security_update")
                after = receiver.findings(report, [], "pilot-01", profile, assessed)
                self.assertFalse(any(row["code"] == "security_update" for row in after))
                archive_gap, = [row for row in after if row["module"] == "apt_indexes"]
                self.assertEqual(archive_gap["alias"], "archive-01")
                self.assertEqual(archive_gap["evidence"], {
                    "status": "stale", "issues": ["expired"], "date": date, "valid_until": valid_until,
                })
                package_gap, = [row for row in after if row["module"] == "apt"]
                self.assertEqual(package_gap["code"], "unknown")
                self.assertFalse(package_gap["evidence"]["updated_index_evidence"])

    def test_image_scan_age_and_coverage_are_independent_of_fresh_export(self):
        instant = timestamp(TIME)
        profile = self.profile()["hosts"]["pilot-01"]
        fresh_scan = stamp(instant - timedelta(hours=3))
        old_scan = stamp(instant - timedelta(hours=37))
        for scan, coverage, critical, expected_gap, expects_finding in (
            (old_scan, 10000, 1, "scan_expired", True),
            (old_scan, 10000, 0, "scan_expired", False),
            (None, 10000, 0, "scan_time_missing", False),
            (fresh_scan, None, 0, "scan_coverage_missing", False),
            (fresh_scan, 7500, 0, "scan_coverage_incomplete", False),
            (fresh_scan, 10000, None, "critical_count_missing", False),
            (fresh_scan, 10000, 0, None, False),
            (fresh_scan, 10000, 1, None, True),
        ):
            with self.subTest(scan=scan, coverage=coverage, critical=critical):
                report = report_at()
                measured(report, "docker_images", "image-01", scanned_at=scan,
                         scan_coverage_bp=coverage, fixable_high=0, fixable_critical=critical)
                results = receiver.findings(report, [], "pilot-01", profile, instant)
                gaps = [issue for row in results if row["code"] == "unknown"
                        for issue in row["evidence"]["scan_issues"]]
                self.assertEqual(gaps, [expected_gap] if expected_gap else [])
                findings = [row for row in results if row["code"] == "image_findings"]
                self.assertEqual(len(findings), int(expects_finding))
                if expects_finding:
                    self.assertEqual(findings[0]["observed_at"], scan)
                    self.assertEqual(findings[0]["uncertainty"], "partial_or_projected" if expected_gap else "observed")

    def test_image_findings_use_both_counts_and_keep_unknown_counts_visible(self):
        instant = timestamp(TIME)
        profile = self.profile()["hosts"]["pilot-01"]
        fresh_scan = stamp(instant - timedelta(hours=1))
        old_scan = stamp(instant - timedelta(hours=37))
        for scan, high, critical, severity, issue in (
            (fresh_scan, 7, 0, "medium", None),
            (fresh_scan, 7, 2, "high", None),
            (fresh_scan, None, 0, None, "high_count_missing"),
            (fresh_scan, None, 2, "high", "high_count_missing"),
            (fresh_scan, 7, None, "medium", "critical_count_missing"),
            (old_scan, 7, 0, "medium", "scan_expired"),
            (fresh_scan, 0, 0, None, None),
        ):
            with self.subTest(scan=scan, high=high, critical=critical):
                report = report_at()
                measured(report, "docker_images", "image-01", scanned_at=scan, scan_coverage_bp=10000,
                         fixable_high=high, fixable_critical=critical)
                results = receiver.findings(report, [], "pilot-01", profile, instant)
                gaps = [row for row in results if row["code"] == "unknown"]
                findings = [row for row in results if row["code"] == "image_findings"]
                self.assertEqual(len(gaps), int(issue is not None))
                self.assertEqual(len(findings), int(severity is not None))
                if issue:
                    self.assertEqual(gaps[0]["evidence"]["scan_issues"], [issue])
                for row in results:
                    self.assertEqual(row["evidence"]["fixable_high"], high)
                    self.assertEqual(row["evidence"]["fixable_critical"], critical)
                if severity:
                    finding, = findings
                    self.assertEqual(finding["observed_at"], scan)
                    self.assertEqual(finding["severity"], severity)
                    self.assertEqual(finding["uncertainty"], "partial_or_projected" if issue else "observed")

    def test_trend_uses_distinct_observations_and_actual_intervals(self):
        instant = timestamp(TIME)
        report = report_at()
        emailed_copy = report_at(stamp(instant - timedelta(hours=1)))
        old = report_at(stamp(instant - timedelta(hours=13)))
        observed_at = stamp(instant - timedelta(hours=2))
        measured(report, "docker_containers", "svc-01", at=observed_at, restart_count=5)
        measured(emailed_copy, "docker_containers", "svc-01", at=observed_at, restart_count=5)
        measured(old, "docker_containers", "svc-01", at=stamp(instant - timedelta(hours=14)), restart_count=2)
        policy = self.profile()["hosts"]["pilot-01"]
        self.assertEqual(receiver.findings(report, [emailed_copy], "pilot-01", policy, instant), [])
        growth, = receiver.findings(report, [emailed_copy, old], "pilot-01", policy, instant)
        self.assertEqual(growth["code"], "restarts_increased")
        self.assertEqual(growth["observed_at"], observed_at)
        self.assertEqual(growth["window_seconds"], 12 * 3600)
        self.assertEqual(growth["evidence"]["delta"], 3)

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
    def test_docker_mounts_ask_kernel_only_for_safe_attributes(self):
        def syscall(number, request, buffer, length, flags):
            self.assertEqual(number, docker_inventory.STATMOUNT)
            self.assertEqual(request._obj.parameter, 0x01 | 0x02 | 0x20)
            record = docker_inventory.MountRecord.from_buffer(buffer)
            record.size = 517
            record.mask = request._obj.parameter
            record.type_offset = 0
            record.parent_id = 10
            record.attrs = 0b1111
            record.propagation = 1 << 20
            buffer[512:517] = b"ext4\0"
            return 0

        with patch.object(docker_inventory, "syscall", side_effect=syscall), patch.object(
            docker_inventory, "mount_ids", return_value=[10, 11],
        ):
            status, records = docker_inventory.mount_tree(42, float("inf"))
        self.assertEqual(status, "ok")
        self.assertEqual(records[0]["parent_alias"], None)
        self.assertEqual(records[1], {
            "alias": "mount-002", "parent_alias": "mount-001", "filesystem": "ext4",
            "measurement_scope": "container_namespace",
            "read_only": True, "nosuid": True, "nodev": True, "noexec": True, "propagation": "shared",
        })

    def test_temperature_uses_bounded_live_bytes_and_keeps_file_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hwmon = root / "devices" / "hwmon0"
            hwmon.mkdir(parents=True)
            attribute = hwmon / "temp1_input"
            attribute.write_text("42000\n")
            inode = attribute.stat().st_ino
            actual_fstat = os.fstat

            def reported_page_size(fd):
                info = actual_fstat(fd)
                if stat.S_ISREG(info.st_mode) and info.st_ino == inode:
                    return SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid, st_size=65536)
                return info

            def as_owner(path, uid, limit, **kwargs):
                self.assertEqual(uid, 0)
                return protected_file(path, os.geteuid(), limit, **kwargs)

            with patch.object(fleet_sources, "HWMON", root / "devices"), patch.object(
                fleet_sources, "SYSFS_DEVICES", root / "devices",
            ), patch.object(os, "fstat", side_effect=reported_page_size), patch.object(
                fleet_sources, "protected_file", side_effect=as_owner,
            ) as read:
                self.assertEqual(fleet_sources.kernel_hardware("hwmon0", "temp1"),
                                 {"temperature_millicelsius": 42000})
                self.assertRaises(ValueError, protected_file, attribute, os.geteuid(), 128)
                attribute.write_text(" " * 128 + "42000\n")
                self.assertEqual(fleet_sources.kernel_hardware("hwmon0", "temp1"), {})
                attribute.unlink()
                os.mkfifo(attribute)
                self.assertEqual(fleet_sources.kernel_hardware("hwmon0", "temp1"), {})
                attribute.unlink()
                outside = root / "temp1_input"
                outside.write_text("42000\n")
                attribute.symlink_to(outside)
                read.reset_mock()
                self.assertEqual(fleet_sources.kernel_hardware("hwmon0", "temp1"), {})
                read.assert_not_called()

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
                inventory = report_at(now())
                packages = [{"package": f"example-package-{index:04d}", "arch": "amd64",
                             "installed": "1:123.456-12~fixture"} for index in range(6000)]
                inventory.update(schema_version=3, inventory={
                    "packages": {"status": "ok", "observed_at": now(), "count": len(packages), "entries": packages},
                    "docker": {"status": "not_configured", "installed_components": [], "snapshot": None},
                })
                self.assertGreaterEqual(len(encode(inventory)), 468011)
                large_mime = transport.encrypted_message(inventory, config)
                self.assertIn(b"linux-status-v3.json.pgp", large_mime)
                self.assertNotIn(b"example-package", large_mime)
                self.assertEqual(transport.unpack(large_mime, str(home), config["recipient"], hosts), inventory)
                self.assertRaises(ValueError, transport.unpack,
                                  large_mime.replace(b"linux-status-v3.json.pgp", b"linux-status-v2.json.pgp"),
                                  str(home), config["recipient"], hosts)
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
