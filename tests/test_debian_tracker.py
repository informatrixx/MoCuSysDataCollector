import io
import tempfile
import time
import unittest
from datetime import timedelta
from pathlib import Path

from mocu_sysdata import debian_tracker
from mocu_sysdata.contracts import encode, timestamp

TIME = "2026-12-04T20:00:00Z"


def report():
    def installed(binary, source, version, proven=True):
        return {"package": binary, "arch": "amd64", "installed": version + "+b1", "source_package": source,
                "source_version": version, "archive_source_match": proven}

    return {
        "legacy": {"os": {"id": "debian", "version_id": "13"}},
        "inventory": {"packages": {"status": "ok", "entries": [
            installed("binary-differently-named", "source-name", "1:2.0-1"),
            installed("binary-addon", "source-name", "1:2.0-1"),
            installed("unverified", "might-match", "1.0-1", False),
            installed("backported", "source-name", "2.0-1~bpo13+1"),
            installed("without-cve", "no-tracker-entry", "3.0-1"),
            installed("new-after-refresh", "out-of-scope", "1.0"),
        ]}},
    }


class DebianTrackerTests(unittest.TestCase):
    def test_stream_projection_matches_source_versions_and_distinguishes_coverage(self):
        def release(status, fixed=None):
            data = {"status": status, "urgency": "high"}
            if fixed is not None:
                data["fixed_version"] = fixed
            return {"releases": {"trixie": data}}

        stream = io.StringIO(encode({
            "source-name": {"CVE-2026-10001": release("resolved", "1:2.0-2"),
                            "CVE-2026-10002": release("resolved", "1:2.0-1"),
                            "CVE-2026-10003": release("resolved", "0"),
                            "CVE-2026-10004": release("open"),
                            "CVE-2026-10005": release("undetermined")},
            "might-match": {"CVE-2026-10002": release("open")},
        }).decode())
        scope = {"trixie": {"source-name", "might-match", "no-tracker-entry"}}
        coverage, rows = debian_tracker.project(debian_tracker.source_entries(stream, time.monotonic() + 2), scope)
        self.assertNotIn("CVE-2026-10003", {row[2] for row in rows})
        at = timestamp(TIME)
        saved = {"schema_version": 1, "retrieved_at": TIME, "published_at": TIME,
                 "scope": {release: sorted(names) for release, names in scope.items()}, "coverage": coverage, "rows": rows}
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            debian_tracker.save_snapshot(directory, saved)
            tracker = debian_tracker.load_snapshot(directory, at)
            self.assertRaises(ValueError, debian_tracker.load_snapshot, directory, at + timedelta(days=3))
        analysis = debian_tracker.evaluate(report(), tracker)
        self.assertEqual(analysis["status"], "partial")
        self.assertEqual(analysis["counts"], {"fix_listed": 1, "no_fix_listed": 1, "undetermined": 1})
        self.assertEqual(analysis["coverage"], {
            "matched_source": 2, "unverified_origin": 1, "unknown_source": 1, "separate_backports": 1,
            "no_tracker_entry": 1, "other_debian_release": 0,
        })
        [fix] = [row for row in analysis["findings"] if row["status"] == "fix_listed"]
        self.assertEqual(fix["source_package"], "source-name")
        self.assertEqual(fix["fix_version"], "1:2.0-2")
        self.assertEqual(fix["packages"], ["binary-addon:amd64", "binary-differently-named:amd64"])
        later = debian_tracker.evaluate(report(), tracker, offset=1)
        self.assertEqual(later["findings"], analysis["findings"][1:])
        self.assertEqual(later["findings_offset"], 1)

    def test_missing_tracker_and_unknown_release_do_not_clear_security_status(self):
        sample = report()
        at = timestamp(TIME)
        self.assertEqual(debian_tracker.evaluate(sample, None)["status"], "not_available")
        sample["legacy"]["os"]["version_id"] = "99"
        empty = {"published_at": TIME, "scope": {}, "coverage": {}, "rules": {}}
        self.assertEqual(debian_tracker.evaluate(sample, empty)["status"], "not_available")

    def test_stream_parser_rejects_duplicate_sources_and_trailing_text(self):
        for payload in ('{"x": {}, "x": {}}', '{"x": {}} followed by garbage'):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                list(debian_tracker.source_entries(io.StringIO(payload), time.monotonic() + 2))
