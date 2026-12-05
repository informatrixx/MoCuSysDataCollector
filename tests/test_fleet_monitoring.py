import tempfile
import unittest
import subprocess
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from mocu_sysdata import debian_tracker, debian_versions, fleet_receiver, monitor_assessment, monitoring, sampling
from mocu_sysdata.contracts import decode, encode, timestamp
from mocu_sysdata.fleet_contract import validate_report
from mocu_sysdata.monitoring_contract import INTERFACE_COUNTERS, SYSTEM_COUNTERS
from test_fleet import SOURCE_DIR, measured, report_at

AT = "2026-12-04T20:00:00Z"
TIME = timestamp(AT)


def stamp(seconds):
    return monitoring.iso(TIME + timedelta(seconds=seconds))


def profile(**host):
    raw = decode((SOURCE_DIR / "examples/fleet.receiver.json").read_bytes())
    raw["notify_sandbox"] = True
    raw["hosts"]["pilot-01"].update(environment="sandbox", expected_interval_seconds=129600, **host)
    return fleet_receiver.config_for(raw)


def fixture(at=AT):
    report = report_at(at)
    report["legacy"]["os"].update(id="debian", version_id="13", arch="amd64", status="ok")
    report.update(schema_version=3, inventory={
        "packages": {"status": "not_configured", "observed_at": None, "count": 0, "entries": []},
        "docker": {"status": "not_configured", "installed_components": [], "snapshot": None},
    })
    report["monitoring"] = {
        "version": 1, "services": [], "timers": [], "mounts": [], "interfaces": [], "system": None,
        "apt": {"status": "not_configured", "omitted": 0, "candidates": []},
    }
    return report


def row(group, alias, **values):
    observed = values.pop("observed_at", AT)
    return {"alias": alias, "status": "ok", "observed_at": observed, **(dict.fromkeys(monitoring.KEYS[group]) | values)}


def apt_fixture():
    report = fixture()
    report["legacy"]["apt"].update(status="ok", archive_codenames=["trixie-security"], index_updated_at=AT,
                                    index_evidence_status="ok")
    measured(report, "apt_indexes", "archive-01", security=True, clock_synchronized=True,
             date=stamp(-3600), valid_until=stamp(86400), unproven_installed_count=0)
    packages = report["inventory"]["packages"]
    packages.update(status="ok", observed_at=AT, count=1, entries=[
        {"package": "fixture-bin", "arch": "amd64", "installed": "1:2.1-1+b1", "source_package": "fixture",
         "source_version": "1:2.1-1", "archive_source_match": True, "archive_suites": ["trixie"]},
    ])
    report["monitoring"]["apt"].update(status="ok", candidates=[
        {"package": "fixture-bin", "arch": "amd64", "installed": "1:2.1-1+b1", "candidate": "1:2.1-2+b1",
         "candidate_source": "fixture", "candidate_source_version": "1:2.1-2", "candidate_security": True,
         "candidate_suites": ["trixie-security"], "held": False, "priority": 500, "plan": "solvable"},
    ])
    tracker = {"published_at": AT, "scope": {"trixie": {"fixture"}}, "coverage": {"trixie": {"fixture"}},
               "rules": {("trixie", "fixture"): {"CVE-2026-1234": ("resolved", "1:2.1-2", "high"),
                                                 "CVE-2026-1235": ("resolved", "1:2.1-2", "medium")}}}
    return report, tracker


class MonitoringTests(unittest.TestCase):
    def test_native_alerts_are_deduplicated_and_need_contrary_evidence(self):
        config = profile(monitoring={
            "services": {"worker": {"mode": "oneshot"}, "web": {"mode": "required"}, "socket": {"mode": "socket"}},
            "timers": {"backup": {"interval_seconds": 86400}},
            "mounts": {"data": {}, "inodes": {"min_available_bytes": 100}},
            "interfaces": {"uplink": {"carrier": True, "network_check": "resolver"}},
        })
        report = fixture()
        report["monitoring"].update(
            services=[
                row("services", "worker", load="loaded", active="inactive", result="success",
                    started_at=stamp(-10), finished_at=AT, exit_status=0),
                row("services", "web", load="not_found", active="inactive"),
                row("services", "socket", load="loaded", active="inactive", socket_active="active"),
            ],
            timers=[row("timers", "backup", load="loaded", active="active", job_matches=True, last_trigger_at=AT,
                        job_active="failed", job_result="exit_code", job_started_at=stamp(-10), job_finished_at=AT,
                        job_exit_status=1, last_success_at=stamp(-4 * 86400))],
            mounts=[row("mounts", "data", present=False, matches=False),
                    row("mounts", "inodes", present=True, matches=True, filesystem="ext4", same_mount=True,
                        total_bytes=1000000, free_bytes=500000, available_bytes=450000, free_inodes=0,
                        total_inodes=100000, read_only=False)],
            interfaces=[{"alias": "uplink", "status": "partial", "observed_at": AT, "carrier": True, "state": "up",
                         "mtu": 1500, "samples": 1, "window_seconds": None, "counter_reset": None,
                         "bond_members": None, "bond_members_up": None, "bond_failover": None,
                         **{f"{key}_delta": None for key in INTERFACE_COUNTERS}}],
        )
        measured(report, "network_checks", "resolver", expected={"dns_ok": True}, dns_ok=False)
        validate_report(report)
        with tempfile.TemporaryDirectory() as temp, fleet_receiver.database(Path(temp)) as db:
            monitor_assessment.record_route(db, config, TIME, "ok")
            db.commit()
            self.assertTrue(fleet_receiver.store(db, report, config, TIME))
            first = monitor_assessment.monitor(db, config, TIME, None)
            db.commit()
            codes = {event["code"] for event in first["events"]}
            self.assertEqual(codes, {"service_state", "timer_failure", "timer_success_overdue", "mount_missing",
                                     "mount_inodes", "network_check"})
            self.assertFalse(any(event["alias"] in ("worker", "socket") for event in first["events"]))
            self.assertFalse(monitor_assessment.monitor(db, config, TIME, None)["events"])
            db.commit()
            partial_at = TIME + timedelta(hours=1)
            partial = fixture(stamp(3600))
            self.assertTrue(fleet_receiver.store(db, partial, config, partial_at))
            latest = monitor_assessment.monitor(db, config, partial_at, None)
            db.commit()
            self.assertFalse(latest["events"])
            self.assertEqual(latest["active_incidents"], len(codes))
            self.assertEqual(latest["hosts"][0]["last_valid_report_at"], stamp(3600))
            self.assertEqual(latest["hosts"][0]["checks"]["mounts"]["data"]["status"], "not_configured")
            healed = fixture(stamp(7200))
            healed["monitoring"]["mounts"] = [row("mounts", "data", observed_at=stamp(7200), present=True,
                matches=True, filesystem="ext4", same_mount=True, read_only=False)]
            self.assertTrue(fleet_receiver.store(db, healed, config, TIME + timedelta(hours=2)))
            transitions = monitor_assessment.monitor(db, config, TIME + timedelta(hours=2), None)["events"]
            self.assertEqual([(event["code"], event["transition"]) for event in transitions], [("mount_missing", "resolved")])

    def test_delivery_route_outage_is_one_gap_and_environments_are_bound(self):
        config = profile(monitoring={"expected_from": stamp(-4 * 86400)})
        with tempfile.TemporaryDirectory() as temp, fleet_receiver.database(Path(temp)) as db:
            monitor_assessment.record_route(db, config, TIME, "error")
            db.commit()
            fault = monitor_assessment.monitor(db, config, TIME, None)
            db.commit()
            self.assertEqual([(r["code"], r["host_id"]) for r in fault["events"]], [("route_gap", None)])
            retry = TIME + timedelta(hours=1)
            monitor_assessment.record_route(db, config, retry, "ok")
            db.commit()
            data = monitor_assessment.monitor(db, config, retry, None)
            db.commit()
            self.assertEqual({(r["code"], r["transition"]) for r in data["events"]},
                             {("route_gap", "resolved"), ("report_missing", "opened")})
            later = TIME + timedelta(hours=2)
            report = fixture(stamp(7200))
            self.assertTrue(fleet_receiver.store(db, report, config, later))
            self.assertFalse(fleet_receiver.store(db, report, config, later + timedelta(seconds=1)))
            new = monitor_assessment.monitor(db, config, later + timedelta(seconds=1), None)
            db.commit()
            self.assertEqual(new["hosts"][0]["last_valid_report_at"], stamp(7200))
            self.assertEqual(new["hosts"][0]["last_delivery_at"], stamp(7201))
            self.assertEqual([(r["code"], r["transition"]) for r in new["events"]], [("report_missing", "resolved")])
            production = deepcopy(config)
            production["hosts"]["pilot-01"]["environment"] = "production"
            with self.assertRaises(ValueError):
                fleet_receiver.assess(db, production, later)
            with self.assertRaises(ValueError):
                fleet_receiver.store(db, report, production, later)

    def test_apt_fix_vs_candidate_freshness_hold_source_and_newer_install(self):
        report, tracker = apt_fixture()
        validate_report(report)
        groups = debian_tracker.evaluate(report, tracker, group_fixes=True)["grouped_fixes"]
        self.assertEqual([(entry["source_package"], entry["cve_count"]) for entry in groups], [("fixture", 2)])
        self.assertNotIn("CVE-", str(groups))
        for variant, expected in (("fresh", "candidate_solvable"), ("stale", "candidate_unknown"),
                                  ("hold", "held"), ("other_source", "candidate_unknown"),
                                  ("other_release", "candidate_unknown"), ("broken", "dependency_blocked")):
            with self.subTest(variant=variant):
                scenario = deepcopy(report)
                candidate = scenario["monitoring"]["apt"]["candidates"][0]
                if variant == "stale":
                    scenario["modules"]["apt_indexes"]["records"][0]["values"]["valid_until"] = stamp(-1)
                if variant == "hold":
                    candidate["held"] = True
                if variant == "other_source":
                    candidate["candidate_source"] = "unrelated-fixture"
                if variant == "other_release":
                    candidate["candidate_suites"] = ["bookworm-security"]
                if variant == "broken":
                    candidate["plan"] = "blocked"
                [evidence] = monitor_assessment.package_candidates(scenario, groups, TIME)
                self.assertEqual(evidence["candidate_state"], expected)
        report["inventory"]["packages"]["entries"][0]["source_version"] = "1:2.1-3"
        self.assertFalse(debian_tracker.evaluate(report, tracker, group_fixes=True)["grouped_fixes"])
        report["inventory"]["packages"]["entries"][0]["archive_suites"] = ["bookworm"]
        self.assertEqual(debian_tracker.evaluate(report, tracker)["coverage"]["other_debian_release"], 1)

    def test_tracker_failure_is_diagnostic_and_fallback_has_debian_ordering(self):
        report, _ = apt_fixture()
        config = profile(monitoring={})
        with tempfile.TemporaryDirectory() as temp, fleet_receiver.database(Path(temp)) as db:
            fleet_receiver.store(db, report, config, TIME)
            monitor_assessment.record_route(db, config, TIME, "ok")
            db.commit()
            status = monitor_assessment.monitor(db, config, TIME, None)
            self.assertEqual([row["code"] for row in status["events"]], ["tracker_gap"])
            self.assertEqual(status["hosts"][0]["package_security"]["status"], "not_available")
        try:
            with patch.object(debian_versions, "apt_pkg", None):
                debian_versions.backend.cache_clear()
                debian_versions.compare.cache_clear()
                self.assertEqual(debian_versions.backend(), "dpkg")
                self.assertLess(debian_versions.compare("2:10~rc1-1", "2:10-1"), 0)
                self.assertGreater(debian_versions.compare("1:1-1", "0:900-1"), 0)
        finally:
            debian_versions.backend.cache_clear()
            debian_versions.compare.cache_clear()

    def test_native_apt_plan_uses_real_depcache_without_installing(self):
        body = r'''
from pathlib import Path
from tempfile import TemporaryDirectory

import apt_pkg
from mocu_sysdata.contracts import validate
from mocu_sysdata.debian_apt import candidate_monitor
from mocu_sysdata.monitoring_contract import APT_POLICY_ROW

with TemporaryDirectory(prefix="mocu-apt-test-") as directory:
    root = Path(directory)
    apt_pkg.init_config()
    for key, value in {
        "Dir::Etc": directory, "Dir::Etc::parts": "-", "Dir::Etc::sourcelist": "sources.list",
        "Dir::Etc::sourceparts": "-", "Dir::State::status": str(root / "status"),
        "Dir::State::lists": str(root / "lists"), "Dir::Cache::pkgcache": "", "Dir::Cache::srcpkgcache": "",
        "APT::Architecture": "amd64",
    }.items():
        apt_pkg.config.set(key, value)
    (root / "sources.list").write_text(f"deb file:{root}/repo trixie-security main\n")
    (root / "lists").mkdir()
    (root / "preferences.d").mkdir()

    def stanza(package, version, fields):
        return f"Package: {package}\nVersion: {version}\nArchitecture: amd64\nDescription: fixture\n{fields}\n\n"

    packages = ("fixture-ok", "fixture-blocked")
    (root / "status").write_text("".join(stanza(name, "1.0", "Status: install ok installed") for name in packages))
    cache_name = apt_pkg.uri_to_filename(f"file:{root}/repo/dists/trixie-security/main/binary-amd64/Packages")
    (root / "lists" / cache_name).write_text(
        stanza("fixture-ok", "2.0", "Filename: pool/fixture.deb\nSize: 4")
        + stanza("fixture-blocked", "2.0", "Filename: pool/fixture2.deb\nSize: 4\nDepends: fixture-dependency-absent")
    )
    apt_pkg.init_system()
    cache = apt_pkg.Cache()
    policy = apt_pkg.DepCache(cache)
    signed_fixture = {item.id: ("trixie-security", True) for item in cache.file_list if not item.not_source}
    result = {}
    observe = candidate_monitor(apt_pkg, cache, policy, signed_fixture, result)
    for name in packages:
        package = cache[name]
        observe(package, package.current_ver, policy.get_candidate_ver(package))
    for row in result["candidates"]:
        validate(row, APT_POLICY_ROW)
        assert row["priority"] == 500
    expected = {"fixture-ok": "solvable", "fixture-blocked": "blocked"}
    actual = {row["package"]: row["plan"] for row in result["candidates"]}
    assert actual == expected, actual
'''
        result = subprocess.run(["/usr/bin/python3", "-B", "-c", body], capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_replay_survives_history_budget_and_sandbox_is_silent_by_default(self):
        config = profile(monitoring={})
        config["notify_sandbox"] = False
        older = fixture()
        newer = fixture(stamp(3600))
        with tempfile.TemporaryDirectory() as temp, fleet_receiver.database(Path(temp)) as db:
            with patch.object(fleet_receiver, "MAX_REPORTS_PER_HOST", 1):
                fleet_receiver.store(db, older, config, TIME)
                latest = TIME + timedelta(hours=1)
                fleet_receiver.store(db, newer, config, latest)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 1)
                self.assertFalse(fleet_receiver.store(db, older, config, latest))
            monitor_assessment.record_route(db, config, latest, "error")
            db.commit()
            status = monitor_assessment.monitor(db, config, latest, None)
            self.assertFalse(status["events"])
            self.assertGreater(status["active_incidents"], 0)

    def test_unknown_host_and_unusable_future_observations_do_not_enter_history(self):
        config = profile(monitoring={})
        report = fixture()
        report["monitoring"]["mounts"] = [row("mounts", "data", observed_at=stamp(900), present=True)]
        with tempfile.TemporaryDirectory() as temp, fleet_receiver.database(Path(temp)) as db:
            with self.assertRaisesRegex(ValueError, "monitoring_timestamp"):
                fleet_receiver.store(db, report, config, TIME)
            report["monitoring"]["mounts"] = []
            report["host_id"] = report["legacy"]["host_id"] = "unlisted-01"
            with self.assertRaisesRegex(ValueError, "report_stale_future_or_unknown"):
                fleet_receiver.store(db, report, config, TIME)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 0)

    def test_kernel_variant_ignores_fallback_and_other_flavor(self):
        report = fixture()
        kernel = report["legacy"]["kernel"]
        kernel.update(running="6.12.20+deb13-amd64", status="ok", installed=[
            {"package": f"linux-image-{suffix}", "arch": "amd64", "version": version}
            for suffix, version in (("6.12.20+deb13-amd64", "6.12.20-1"), ("6.12.8+deb13-amd64", "6.12.8-1"),
                                    ("6.12.27+deb13-cloud-amd64", "6.12.27-1"))
        ])
        self.assertFalse(monitor_assessment.kernel_evidence(report, None)[0])
        kernel["installed"].append({"package": "linux-image-6.12.23+deb13-amd64", "arch": "amd64", "version": "6.12.23-1"})
        self.assertTrue(monitor_assessment.kernel_evidence(report, None)[0])

    def test_timer_clocks_and_counters_use_utc_and_no_negative_deltas(self):
        first = datetime(2026, 3, 29, 0, 59, tzinfo=timezone.utc)
        next_time = datetime(2026, 3, 29, 1, 1, tzinfo=timezone.utc)
        path = "/org/freedesktop/systemd1/unit/fixture"
        with patch.object(monitoring, "dbus", side_effect=[path, int(first.timestamp()) * 10**6,
                           int(next_time.timestamp()) * 10**6, 0]):
            data = monitoring.timer_clocks("sample.timer")
        self.assertEqual(data, {"last_trigger_at": "2026-03-29T00:59:00Z", "next_trigger_at": "2026-03-29T01:01:00Z",
                                "next_clock": "realtime"})
        with (
            patch.object(monitoring, "dbus", side_effect=[path, 0, 0, 31_000_000]),
            patch.object(monitoring.time, "monotonic_ns", return_value=1_000_000_000),
        ):
            self.assertEqual(monitoring.timer_clocks("sample.timer")["next_clock"], "monotonic")
        sequence = [(TIME + timedelta(minutes=15 * idx), identity, dict.fromkeys(INTERFACE_COUNTERS, value))
                    for idx, (identity, value) in enumerate(((("boot", 3), 110), (("boot", 3), 2), (("boot", 3), 5)))]
        counters = sampling.counter_window(sequence, INTERFACE_COUNTERS)
        self.assertTrue(counters["counter_reset"])
        self.assertEqual(counters["rx_errors_delta"], 3)
        self.assertEqual(counters["window_seconds"], 900)
        boot = sampling.counter_window([(TIME, "old", dict.fromkeys(SYSTEM_COUNTERS, 4)),
            (TIME + timedelta(minutes=15), "new", dict.fromkeys(SYSTEM_COUNTERS, 0))], SYSTEM_COUNTERS)
        self.assertTrue(boot["counter_reset"])
        self.assertIsNone(boot["oom_kills_delta"])


if __name__ == "__main__":
    unittest.main()
