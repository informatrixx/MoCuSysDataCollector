import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mocu_sysdata import cron, fleet, fleet_receiver, monitor_assessment
from mocu_sysdata.contracts import encode
from mocu_sysdata.fleet_contract import validate_report
from test_fleet_monitoring import AT, TIME, fixture, profile

SECRET = b"canary-secret-never-export"


class CronTests(unittest.TestCase):
    def test_system_and_user_projection_exclude_commands_users_environment_and_input(self):
        private = b"secret-account"
        fixture_bytes = (
            b"# " + SECRET + b"\n" + b"MAILTO = contact@example.invalid\n" + b"ENV=" + SECRET + b"\n"
            + b"05 01 * JAN MON " + private + b" /private/job --password " + SECRET + b"%private-stdin\n"
            + b"*/15 0-23/2 1,15 * 5 " + private + b" echo " + SECRET + b"\n"
            + b"@reboot " + private + b" exec /private/report\n"
            + b"@daily " + private + b" run /private/report\n"
            + b"61 12 * * * " + private + b" invalid\n"
            + b"@monthly " + private + b"\n"
            + b"0 0 * * * " + private + b" no-final-newline"
        )
        observed = cron.project(fixture_bytes, system=True)
        self.assertEqual(observed["unsupported"], 3)
        self.assertEqual(observed["schedules"], ["*/15 0-23/2 1,15 * 5", "0 0 * * *", "5 1 * 1 1", "@reboot"])
        for token in (SECRET, b"secret-account", b"private-stdin", b"/private/", b"MAILTO", b"ENV"):
            self.assertNotIn(token, encode(observed))
        shell_bytes = b"@weekly /private/user-job\n0 0 * * Fri \xffcommand\n"
        user = cron.project(shell_bytes, system=False)
        self.assertEqual(user["schedules"], ["0 0 * * 0", "0 0 * * 5"])
        self.assertEqual(user["unsupported"], 0)
        self.assertNotIn(b"user-job", encode(user))

    def test_whitelist_and_source_statuses(self):
        sources = cron.sources_for({
            "system": {"kind": "system"},
            "rotation": {"kind": "system_file", "name": "example-rotate"},
            "user-jobs": {"kind": "user_export", "uid": 1001},
        })
        with patch.object(cron, "protected_file", side_effect=[
            FileNotFoundError(), b"@daily generic-account /private/tool\n",
            encode({"schema_version": 1, "read_state": "read", "observed_at": "2026-12-01T20:00:00Z", "schedules": ["0 * * * *"],
                    "omitted": 0, "unsupported": 0}),
        ]) as read, patch.object(cron, "now", return_value=AT):
            rotation, system, user = cron.read_sources(sources)
        self.assertEqual([rotation["status"], system["status"], user["status"]], ["not_available", "ok", "stale"])
        self.assertEqual(system["schedules"], ["0 0 * * *"])
        self.assertEqual(read.call_args_list[0].args, (Path("/etc/cron.d/example-rotate"), 0, cron.MAX_CRONTAB))
        self.assertEqual(read.call_args_list[1].args, (Path("/etc/crontab"), 0, cron.MAX_CRONTAB))
        self.assertEqual(read.call_args_list[2].args, (cron.export_path("user-jobs"), 1001, cron.MAX_EXPORT))
        for spec in ({"kind": "system_file", "name": "../crontab"}, {"kind": "system_file", "name": "*.conf"},
                     {"kind": "system", "path": "/elsewhere"}, {"kind": "user_export", "uid": True}):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                cron.sources_for({"example": spec})

    def test_size_limits_and_invalid_export_are_visible(self):
        padded = b"@hourly /private/tool\n" * 75
        summary = cron.project(padded, system=False)
        self.assertEqual(len(summary["schedules"]), 64)
        self.assertEqual(summary["omitted"], 11)
        with self.assertRaisesRegex(ValueError, "cron_bytes"):
            cron.project(b"x" * (cron.MAX_CRONTAB + 1), system=True)
        malicious = encode({"schema_version": 1, "read_state": "read", "observed_at": AT, "schedules": ["99 12 * * *"],
                            "omitted": 0, "unsupported": 0})
        with patch.object(cron, "protected_file", return_value=malicious):
            row, = cron.read_sources({"user": {"kind": "user_export", "uid": 1001}})
        self.assertEqual(row["status"], "error")
        self.assertFalse(row["schedules"])

    def test_optional_cron_in_report_and_receiver(self):
        config = profile(monitoring={})
        report = fixture()
        validate_report(report)
        data = {"alias": "system-jobs", "source": "system", "status": "ok", "observed_at": AT,
                "schedules": ["0 3 * * *", "@reboot"], "omitted": 0, "unsupported": 0}
        report["monitoring"]["cron"] = [data]
        validate_report(report)
        with tempfile.TemporaryDirectory() as temp, fleet_receiver.database(Path(temp)) as db:
            fleet_receiver.store(db, report, config, TIME)
            monitor_assessment.record_route(db, config, TIME, "ok")
            db.commit()
            status = monitor_assessment.monitor(db, config, TIME, None)
            self.assertEqual(status["hosts"][0]["cron"], [data])
            self.assertEqual(status["events"], [])
        data["schedules"] = ["0 3 * * * /private/command"]
        with self.assertRaises(ValueError):
            validate_report(report)

    def test_default_does_not_read_cron(self):
        opts = fleet.options_for({"sample_seconds": 0, "system": False, "services": {}, "interfaces": {},
                                  "exports": {}, "monitoring": {"services": {}, "mounts": {}, "timers": {}}})
        self.assertEqual(opts["monitoring"]["cron"], {})
        with patch.object(cron, "read_sources", side_effect=AssertionError):
            result = fleet.collect_v2({"apt_codenames": [], "host_id": "pilot-01", "environment": "sandbox",
                                       "apt_success": None, "reboot_marker": None, "filesystems": {}, "backup": {}, "docker": {}},
                                      opts)
        self.assertNotIn("cron", result["monitoring"])


if __name__ == "__main__":
    unittest.main()
