import fcntl
import json
import os
import subprocess
import sys
import tempfile
import unittest
from email import policy
from email.parser import BytesParser
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mocu_sysdata import collectors, debian_apt, mail
from mocu_sysdata.contracts import MAX_REPORT, decode, encode, validate

BASE = Path(__file__).resolve().parent.parent
TIME = "2026-12-01T05:30:00Z"
SECRET = "fixture-secret-internal.example"
SAMPLE = json.loads((BASE / "examples/config.sandbox.json").read_text())


def export(path, data):
    path.write_bytes(encode({"schema_version": 1, **data}))
    return {"path": str(path), "uid": os.geteuid()}


class ObservationTests(unittest.TestCase):
    def test_only_approved_fields_and_raw_values_are_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            marker = path / "marker"
            marker.write_text(SECRET)
            config = {
                **SAMPLE,
                "apt_success": export(path / "apt", {"updated_at": TIME}),
                "reboot_marker": {"path": str(marker), "uid": os.geteuid()},
                "backup": {
                    "nightly": export(path / "backup", {"observed_at": TIME, "last_success_at": TIME,
                                                         "outcome": "failure"}),
                    "secondary": export(path / "rejected", {"log": SECRET}),
                },
                "docker": {
                    "web": {"export": export(path / "web", {"image": SECRET + "/image:tag",
                                                           "platform": "linux/amd64", "observed_at": TIME,
                                                           "runtime": "stopped"}),
                            "image": SECRET + "/image:tag", "platform": "linux/amd64"},
                    "other": {"export": None, "image": SECRET, "platform": "linux/amd64"},
                },
                "filesystems": {"data": "/configured-local-fixture"},
            }
            disk = {"alias": "data", "status": "ok", "total_bytes": 1000, "available_bytes": 8,
                    "total_inodes": 100, "free_inodes": 5}

            def worker(name, *_):
                if name == "apt":
                    return debian_apt.read_apt([])
                return [disk]

            with patch.object(collectors, "run_worker", side_effect=worker):
                report = collectors.collect(config)
            validate(report)
            self.assertEqual(report["apt"]["index_updated_at"], TIME)
            self.assertEqual(report["reboot"]["marker_present"], True)
            self.assertEqual(report["disk"]["filesystems"], [disk])
            self.assertEqual(report["backup"]["status"], "partial")
            self.assertEqual(report["backup"]["jobs"][0]["outcome"], "failure")
            self.assertEqual(report["backup"]["jobs"][1]["status"], "error")
            self.assertIsNone(report["docker"]["services"][0]["runtime"])
            self.assertEqual(report["docker"]["services"][1]["observed_at"], TIME)
            self.assertNotIn(SECRET.encode(), encode(report))
            self.assertNotIn(b"/configured-local-fixture", encode(report))

    def test_missing_marker_and_untrusted_marker_are_distinct(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            target = path / "target"
            target.write_text(SECRET)
            link = path / "link"
            link.symlink_to(target)
            config = {**SAMPLE, "reboot_marker": {"path": str(path / "missing"), "uid": os.geteuid()}}
            self.assertEqual(collectors.collect(config)["reboot"], {"status": "not_available", "marker_present": False})
            config["reboot_marker"]["path"] = str(link)
            self.assertEqual(collectors.collect(config)["reboot"], {"status": "error", "marker_present": None})

    def test_report_byte_limit_keeps_component_and_signals_truncation(self):
        rows = [{"package": f"example-{index}", "arch": "amd64", "installed": None, "candidate": None,
                 "hold": False, "security_versions": [f"{number}" + ("x" * 120) for number in range(12)]}
                for index in range(160)]
        apt = {**collectors.EMPTY_APT, "status": "ok", "archive_codenames": ["trixie-security"], "packages": rows}
        with patch.object(collectors, "run_worker", return_value=(apt, collectors.EMPTY_KERNEL.copy())):
            report = collectors.collect(SAMPLE)
        self.assertLessEqual(len(encode(report)), MAX_REPORT)
        self.assertTrue(report["apt"]["truncated"])
        self.assertGreater(len(report["apt"]["packages"]), 0)


class AptTests(unittest.TestCase):
    def test_only_signed_version_strings_and_apts_own_choice(self):
        def version(value, *ids):
            return SimpleNamespace(ver_str=value, file_list=[
                (SimpleNamespace(id=number, not_source=number == 0), 0) for number in ids
            ])

        def package(name, installed, candidate, versions, state=1):
            return SimpleNamespace(name=name, architecture="amd64", current_ver=installed, picked=candidate,
                                   version_list=versions, selected_state=state)

        kernel = version("1:6.12.2-1", 0, 1)
        pinned = version("1:2.0-1", 1)
        security = version("2:1.0-1", 2)
        packages = [
            package("public-package", version("1:1.0-1", 0, 1), pinned, [pinned, security], 2),
            package("public-other", version("9.0-private", 0, 3), version("1.2-private", 3),
                    [security, version("5.0-private", 3)]),
            package("private-only", version("1.0-private", 0, 3), version("2.0-private", 3), []),
            package("linux-image-6.12.2-debian-amd64", kernel, kernel, [kernel]),
        ]
        rows, kernels, running, _, _ = debian_apt.package_rows(
            packages, lambda record: record.picked, {1: ("trixie", False), 2: ("trixie-security", True)},
            2, "6.12.2-debian-amd64",
        )
        self.assertEqual(rows[1], {"package": "public-package", "arch": "amd64",
                                   "installed": "1:1.0-1", "candidate": "1:2.0-1", "hold": True,
                                   "security_versions": ["2:1.0-1"]})
        self.assertIsNone(rows[0]["installed"])
        self.assertIsNone(rows[0]["candidate"])
        self.assertNotIn(b"private", encode(rows))
        self.assertEqual(kernels[0]["version"], "1:6.12.2-1")
        self.assertEqual(running, "6.12.2-debian-amd64")

    @unittest.skipUnless(Path(debian_apt.APT_HELPER).is_file(), "Debian apt-helper is unavailable")
    def test_package_index_hash_checks_data_and_size(self):
        import hashlib

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "Packages"
            payload = b"Package: example\nVersion: 1.0\n"
            path.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            self.assertTrue(debian_apt.matches_index(path, len(payload), digest))
            self.assertFalse(debian_apt.matches_index(path, len(payload) - 1, digest))
            self.assertFalse(debian_apt.matches_index(path, len(payload), "a" * 64))


class MailTests(unittest.TestCase):
    def test_cli_end_to_end_and_invalid_input(self):
        command = [sys.executable, "-B", "-m", "mocu_sysdata", "--config", str(BASE / "examples/config.sandbox.json")]
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp) / "state"
            result = subprocess.run([*command, "collect"], cwd=BASE, capture_output=True, check=True)
            validate(decode(result.stdout))
            self.assertEqual(result.stderr, b"")
            self.assertFalse(state.exists())

            result = subprocess.run([*command, "run", "--state-dir", str(state)], cwd=BASE, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(state.exists())

            result = subprocess.run([*command, "run", "--send", "--state-dir", str(state)],
                                    cwd=BASE, capture_output=True, check=True)
            self.assertEqual(result.stderr, b"handoff_accepted\n")
            messages = list((state / "test-inbox").glob("*.eml"))
            self.assertEqual(len(messages), 1)
            message = BytesParser(policy=policy.default).parsebytes(messages[0].read_bytes())
            self.assertEqual(message["Subject"], "[MoCuSysDataCollector] pilot-01")
            self.assertEqual(str(message["To"]), SAMPLE["recipient"])
            attachment, = message.iter_attachments()
            self.assertEqual(attachment.get_filename(), "linux-status-v1.json")
            validate(decode(attachment.get_payload(decode=True)))
            self.assertIn("Erfasst:", message.get_body().get_content())

            report = collectors.collect(SAMPLE)
            rendered = subprocess.run([*command, "render-mail", "-"], cwd=BASE, input=encode(report),
                                      capture_output=True, check=True)
            self.assertIn(b"linux-status-v1.json", rendered.stdout)
            report["recipient"] = SECRET
            rejected = subprocess.run([*command, "render-mail", "-"], cwd=BASE, input=encode(report),
                                      capture_output=True)
            self.assertEqual(rejected.stdout, b"")
            self.assertEqual(rejected.stderr, b"operation_failed\n")

    def test_retries_keep_id_and_stop_after_three_attempts(self):
        sent = []

        def fixture_mta(message, report, config, directory):
            sent.append(report["report_id"])
            raise OSError(SECRET)

        with tempfile.TemporaryDirectory() as temp, patch.object(mail, "event") as events:
            path = Path(temp)
            for _ in range(4):
                self.assertFalse(mail.send_run(SAMPLE, path, collectors.collect, submit=fixture_mta))
                self.assertLessEqual(len(list(path.glob("report-*.json"))), 3)
            self.assertEqual(sent.count(sent[0]), 3)
            self.assertFalse((path / f"report-{sent[0]}.json").exists())
            self.assertNotIn(SECRET, str(events.call_args_list))

    def test_pending_report_cannot_be_forwarded_after_route_change(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(mail, "event") as events:
            path = Path(temp)
            mail.send_run(SAMPLE, path, collectors.collect, submit=lambda *_: False)
            queued, = path.glob("report-*.json")
            changed = {**SAMPLE, "recipient": "another@example.invalid"}
            mail.send_run(changed, path, collectors.collect, submit=lambda *_: True)
            self.assertFalse(queued.exists())
            events.assert_any_call("queue_entry_discarded")

    def test_parallel_run_does_not_collect_or_send(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(mail, "event"):
            path = Path(temp)
            fd = os.open(path / ".lock", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "wb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertFalse(mail.send_run(SAMPLE, path, lambda _: self.fail("parallel collect")))

    def test_sendmail_compatible_handoff_uses_fixed_args(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            fake = path / "fake-sendmail"
            fake.write_text("#!/usr/bin/python3\nimport pathlib, sys\n"
                            "base = pathlib.Path(__file__).parent\n"
                            "(base / 'args').write_text(repr(sys.argv[1:]))\n"
                            "(base / 'message').write_bytes(sys.stdin.buffer.read())\n")
            fake.chmod(0o700)
            config = {**SAMPLE, "environment": "production"}
            report = collectors.collect(config)
            mime = mail.render(report, config)
            with patch.object(mail, "SENDMAIL", str(fake)):
                self.assertTrue(mail.handoff(mime, report, config, path))
            self.assertEqual((path / "message").read_bytes(), mime)
            self.assertEqual((path / "args").read_text(),
                             repr(["-i", "-f", config["sender"], "--", config["recipient"]]))

    def test_handoff_timeout_is_a_technical_failure(self):
        config = {**SAMPLE, "environment": "production"}
        with patch.object(mail.subprocess, "Popen") as process_factory, patch.object(mail.os, "killpg") as kill:
            process = process_factory.return_value.__enter__.return_value
            process.pid = 123
            process.communicate.side_effect = [subprocess.TimeoutExpired("fake", 20), (None, None)]
            self.assertFalse(mail.handoff(b"mime", None, config, None))
            kill.assert_called_once_with(123, mail.signal.SIGKILL)
