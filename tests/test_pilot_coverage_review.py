"""Regression cases for APT installation generations and CPU evidence."""
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from mocu_sysdata import fleet_contract, fleet_receiver, monitor_assessment, pilot_profile, report_delivery, sampling
from mocu_sysdata.apt_policy_export import read_policy
from mocu_sysdata.contracts import decode, encode, now, timestamp
from test_fleet import SOURCE_DIR, measured
from test_issue4_pilot import combined

AT = now()
INSTANT = timestamp(AT)
GENERATION = {"device": 1, "inode": 2, "changed_ns": 3, "size": 4}
SYSTEM_VALUES = {"uptime_seconds": 172800, "cpu_busy_bp": 300, "swap_pages_in": 0, "swap_pages_out": 4, "oom_kills": 5}


def stamp(instant):
    return instant.strftime("%Y-%m-%dT%H:%M:%SZ")


def monitoring(**updates):
    return {"version": 1, "services": [], "timers": [], "mounts": [], "interfaces": [], "system": None,
            "apt": {"status": "not_configured", "omitted": 0, "candidates": []}, **updates}


class PilotCoverageReviewTests(unittest.TestCase):
    def apt_report(self):
        report = combined(AT)
        report["legacy"]["os"].update(id="debian", version_id="13")
        updated = stamp(INSTANT - timedelta(hours=2))
        legacy = report["legacy"]["apt"]
        legacy.update(archive_codenames=["trixie", "trixie-updates", "trixie-security"],
                      index_evidence_status="ok", index_updated_at=updated)
        measured(report, "apt_indexes", "security", date=updated, valid_until=stamp(INSTANT + timedelta(days=1)),
                 security=True, clock_synchronized=True)
        return report

    def assess(self, report):
        config = fleet_receiver.config_for(decode((SOURCE_DIR / "examples/fleet.pilot.receiver.json").read_bytes()))
        bundle = report_delivery.bundle_for(report)
        with TemporaryDirectory() as directory, fleet_receiver.database(Path(directory)) as db:
            for entry in (bundle["snapshot"], bundle["operations"]):
                fleet_receiver.store(db, entry, config, INSTANT)
            result = monitor_assessment.monitor(db, config, INSTANT, tracker=None)
        return result["hosts"][0]

    def test_apt_null_result_requires_current_installation_generation(self):
        original = self.apt_report()
        apt = original["legacy"]["apt"]
        observation = {"schema_version": 2, "generation": GENERATION,
                       "observed_at": stamp(INSTANT - timedelta(hours=1)), "index_updated_at": apt["index_updated_at"],
                       "evaluated_count": 1, "installed_count": 1, "omitted": 0, "candidates": []}
        original["inventory"]["packages"]["entries"][0].update(installed="2.0-1", source_version="2.0-1")
        proof = [("public-tool", "amd64", "2.0-1", "public-source", "2.0-1", True, ["trixie-security"])]
        rollback_candidate = {"package": "public-tool", "arch": "amd64", "installed": "1.0-1",
                              "candidate": "2.0-1", "candidate_source": "public-source", "candidate_source_version": "2.0-1",
                              "candidate_security": True, "candidate_suites": ["trixie-security"], "held": False,
                              "priority": 500, "plan": "solvable"}
        changes = [
            ({"installed": "1.0-1", "source_version": "1.0-1"}, [rollback_candidate], "observed_candidates"),
            ({"package": "another-tool", "source_package": "another-source"}, [], "none_in_evaluated_scope"),
        ]
        for change, candidates, fresh_result in changes:
            with self.subTest(change=change):
                report = deepcopy(original)
                packages = report["inventory"]["packages"]
                packages["entries"][0].update(change)
                changed = GENERATION | {"changed_ns": 4}
                refreshed = observation | {"generation": changed, "candidates": candidates, "observed_at": AT}
                for observed, expected in ((observation, "unknown"), (refreshed, fresh_result)):
                    with patch("mocu_sysdata.apt_policy_export.protected_file", return_value=encode(observed)), patch(
                        "mocu_sysdata.apt_policy_export.dpkg_generation", return_value=changed
                    ):
                        policy = read_policy({"path": "/approved", "uid": 1001}, apt, packages, proof, INSTANT,
                                             collected_generation=changed)
                    report["monitoring"] = monitoring(apt=policy)
                    self.assertNotIn("generation", policy)
                    self.assertEqual(self.assess(report)["apt_policy"]["status"], expected)

        for current_generation, expected in ((GENERATION, "none_in_evaluated_scope"),
                                             (GENERATION | {"inode": 5}, "unknown")):
            with patch("mocu_sysdata.apt_policy_export.protected_file", return_value=encode(observation)), patch(
                "mocu_sysdata.apt_policy_export.dpkg_generation", return_value=current_generation
            ):
                scope = read_policy({"path": "/approved", "uid": 1001}, apt, original["inventory"]["packages"], [], INSTANT,
                                    collected_generation=GENERATION)
            original["monitoring"] = monitoring(apt=scope)
            assessment = self.assess(original)
            self.assertEqual(assessment["apt_policy"]["status"], expected)
            area = next(row for row in assessment["coverage"]["areas"] if row["area"] == "apt")
            self.assertEqual(area["coverage_status"], "unknown" if expected == "unknown" else "available")
        legacy = scope | {"source": "approved_export", "status": "ok", "observed_at": AT}
        original["monitoring"] = monitoring(apt=legacy)
        self.assertEqual(self.assess(original)["apt_policy"]["status"], "unknown")

    def sample_rows(self, *, cpu_count=95, gap=False, change=None):
        rows = []
        absent = {4, 8, 12, 16, 20} if cpu_count == 90 else set(range(95 - cpu_count))
        if gap:
            absent |= {35, 36, 37, 38}
        for index in range(95):
            age = (95 - index) * 900
            row = {"at": stamp(INSTANT - timedelta(seconds=age)), "cpu_bp": None if index in absent else 250,
                   "uptime": SYSTEM_VALUES["uptime_seconds"] - age, "boot": "boot-a",
                   "system_counters": {key: SYSTEM_VALUES[key] for key in ("swap_pages_in", "swap_pages_out", "oom_kills")}}
            if index < 70 and change == "boot":
                row["boot"] = "previous-boot"
            if index < 70 and change == "clock":
                row["uptime"] += 180
            if index < 70 and change == "reset":
                row["system_counters"]["oom_kills"] = 20
            rows.append(row)
        return rows

    def test_daily_system_coverage_needs_cpu_history_as_well_as_counters(self):
        for inputs, sufficient in (
            ({"cpu_count": 0}, False), ({"cpu_count": 1}, False), ({"cpu_count": 89}, False),
            ({"cpu_count": 90}, True), ({"gap": True}, False), ({"change": "boot"}, False),
            ({"change": "clock"}, False), ({"change": "reset"}, False),
        ):
            with self.subTest(inputs=inputs):
                report = combined(AT)
                system = [fleet_contract.record("system", "system", "ok", "kernel", at=AT, values=SYSTEM_VALUES)]
                with patch.object(sampling, "read_samples", return_value=self.sample_rows(**inputs)), patch.object(
                    sampling, "current_boot", return_value="boot-a"
                ), patch.object(sampling, "now", return_value=AT), patch("mocu_sysdata.monitoring.now", return_value=AT):
                    system, _ = sampling.summarize(Path("/unused"), INSTANT, system, [])
                    sample, _ = sampling.monitoring_windows(Path("/unused"), INSTANT, system, [], {})
                self.assertEqual(sample["daily_coverage"], "sufficient" if sufficient else "insufficient")
                self.assertIsNotNone(sample["oom_kills_delta"])  # Short valid deltas still survive.
                report["modules"]["system"] = fleet_contract.section(system)
                report["monitoring"] = monitoring(system=sample)
                profile = monitor_assessment.host_policy({"pilot_profile": "debian-docker-v1"})
                coverage = pilot_profile.coverage(report, profile, INSTANT, True)
                area = next(row for row in coverage["areas"] if row["area"] == "system")
                self.assertEqual(area["coverage_status"], "available" if sufficient else "unknown")
