"""Public Debian Security Tracker projection and source-version matching."""
import gzip
import io
import json
import os
import re
import subprocess
import time
from datetime import timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .contracts import PACKAGE, VERSION, decode, encode, fields, matches, protected_file, timestamp, _unique_pairs
from .debian_advisories import track
from .debian_versions import backend, compare
from .mail import atomic_write

URL = "https://security-tracker.debian.org/tracker/data/json"
RELEASES = {"12": "bookworm", "13": "trixie"}
MAX_AGE = timedelta(hours=48)
MAX_FEED = 192 * 1024 * 1024
MAX_ENTRY = 2 * 1024 * 1024
MAX_SNAPSHOT = 16 * 1024 * 1024
MAX_RESULTS = 128
CVE = r"CVE-[0-9]{4}-[0-9]{4,10}"
STATES = ("open", "resolved", "undetermined")
URGENCY = ("high", "medium", "low", "unimportant", "end-of-life", "not yet assigned", "unknown")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def source_entries(stream, deadline):
    """Stream the JSON object one vulnerability at a time, even for large sources."""
    decoder = json.JSONDecoder(object_pairs_hook=_unique_pairs)
    buffer = ""
    start = 0
    received = 0
    eof = False

    def refill(minimum=65536):
        nonlocal buffer, start, received, eof
        if eof or time.monotonic() > deadline:
            raise ValueError("tracker_read_incomplete")
        buffer = buffer[start:]
        start = 0
        size = min(max(minimum, len(buffer)), MAX_ENTRY - len(buffer))
        if size <= 0:
            raise ValueError("tracker_entry_limit")
        chunk = stream.read(size)
        eof = not chunk
        received += len(chunk)
        if received > MAX_FEED:
            raise ValueError("tracker_feed_limit")
        buffer += chunk

    def peek():
        nonlocal start
        while True:
            while start < len(buffer) and buffer[start] in " \t\r\n":
                start += 1
            if start < len(buffer):
                return buffer[start]
            if eof:
                return ""
            refill()

    def expect(token):
        nonlocal start
        if peek() != token:
            raise ValueError("tracker_json")
        start += 1

    def value():
        nonlocal start
        peek()
        while True:
            try:
                result, end = decoder.raw_decode(buffer, start)
                start = end
                return result
            except json.JSONDecodeError:
                refill()

    def keys():
        seen = set()
        expect("{")
        if peek() != "}":
            while True:
                key = value()
                if not isinstance(key, str) or key in seen or len(seen) >= 100000:
                    raise ValueError("tracker_json_key")
                seen.add(key)
                expect(":")
                yield key
                if peek() != ",":
                    break
                expect(",")
        expect("}")

    for package in keys():
        for vulnerability in keys():
            entry = value()
            if not isinstance(entry, dict):
                raise ValueError("tracker_issue_shape")
            yield package, vulnerability, entry
    if peek():
        raise ValueError("tracker_trailing_data")


def inventory_rows(report):
    inventory = report.get("inventory", {}).get("packages", {})
    return inventory.get("entries", []) if inventory.get("status") in ("ok", "partial") else []


def release_of(report):
    os_release = report["legacy"]["os"]
    return RELEASES.get(os_release["version_id"]) if os_release["id"] == "debian" else None


def release_suites(release):
    return {release, release + "-updates", release + "-security"} if release else set()


def scope_for(reports):
    scope = {}
    for report in reports:
        release = release_of(report)
        if release is not None:
            scope.setdefault(release, set()).update(
                row["source_package"] for row in inventory_rows(report) if row.get("source_package")
            )
            if report.get("host_security", {}).get("kernel_build_verified") is True:
                scope[release].add("linux")
    return scope


def project(entries, scope):
    known = {release: set() for release in scope}
    requested = set().union(*scope.values())
    rows = []
    for package, cve, detail in entries:
        if package not in requested or not matches(cve, CVE):
            continue
        releases = detail.get("releases", {})
        if not isinstance(releases, dict):
            raise ValueError("tracker_issue_shape")
        for release, packages in scope.items():
            if package not in packages or release not in releases:
                continue
            known[release].add(package)
            detail_for_release = releases[release]
            if not isinstance(detail_for_release, dict):
                raise ValueError("tracker_release_shape")
            status = detail_for_release.get("status")
            if status not in STATES:
                status = "undetermined"
            fixed = detail_for_release.get("fixed_version")
            if fixed == "0" and status == "resolved":
                continue
            if fixed == "0" or not matches(fixed, VERSION):
                fixed = None
            if status == "resolved" and fixed is None:
                status = "undetermined"
            urgency = detail_for_release.get("urgency")
            rows.append([release, package, cve, status, fixed, urgency if urgency in URGENCY else "unknown"])
            if len(rows) > 160000:
                raise ValueError("tracker_projection_limit")
    return {release: sorted(packages) for release, packages in known.items()}, sorted(rows, key=lambda row: row[:3])


def utc_date(instant):
    return instant.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch_snapshot(scope, instant):
    if not any(scope.values()):
        raise ValueError("tracker_scope_empty")
    opener = build_opener(NoRedirect())
    request = Request(URL, headers={"Accept-Encoding": "gzip"})
    with opener.open(request, timeout=15) as web:
        modified = parsedate_to_datetime(web.headers.get("Last-Modified", ""))
        if modified.tzinfo is None or not timedelta(0) <= instant - modified < MAX_AGE:
            raise ValueError("tracker_upstream_stale")
        if web.headers.get("Content-Encoding") == "gzip":
            raw = gzip.GzipFile(fileobj=web)
        elif web.headers.get("Content-Encoding") in (None, "identity"):
            raw = web
        else:
            raise ValueError("tracker_content_encoding")
        with io.TextIOWrapper(raw, encoding="utf-8") as text:
            known, rows = project(source_entries(text, time.monotonic() + 120), scope)
    if not any(known.values()):
        raise ValueError("tracker_no_matching_release")
    return {"schema_version": 1, "retrieved_at": utc_date(instant), "published_at": utc_date(modified),
            "scope": {release: sorted(names) for release, names in scope.items()}, "coverage": known, "rows": rows}


def save_snapshot(directory, snapshot):
    raw = encode(snapshot)
    if len(raw) > MAX_SNAPSHOT:
        raise ValueError("tracker_snapshot_budget")
    atomic_write(directory / "debian-tracker.json", raw)


def load_snapshot(directory, instant):
    result = decode(protected_file(Path(directory).absolute() / "debian-tracker.json", os.geteuid(), MAX_SNAPSHOT))
    fields(result, ("schema_version", "retrieved_at", "published_at", "scope", "coverage", "rows"))
    if result["schema_version"] != 1 or any(
        not timedelta(0) <= instant - timestamp(result[key]) < MAX_AGE for key in ("retrieved_at", "published_at")
    ):
        raise ValueError("tracker_snapshot_stale")
    def package_sets(value):
        if not isinstance(value, dict) or set(value) - set(RELEASES.values()):
            raise ValueError("tracker_coverage")
        sets = {}
        for release, names in value.items():
            if not isinstance(names, list) or not all(matches(name, PACKAGE) for name in names):
                raise ValueError("tracker_coverage")
            sets[release] = set(names)
        return sets

    scope = package_sets(result["scope"])
    coverage = package_sets(result["coverage"])
    if any(not names <= scope.get(release, set()) for release, names in coverage.items()):
        raise ValueError("tracker_coverage")
    rules = {}
    rows = result["rows"]
    if not isinstance(rows, list) or len(rows) > 160000:
        raise ValueError("tracker_rows")
    for row in rows:
        if not isinstance(row, list) or len(row) != 6:
            raise ValueError("tracker_row")
        release, package, cve, status, fixed, urgency = row
        if not isinstance(release, str) or not matches(package, PACKAGE) or package not in coverage.get(
            release, ()
        ) or not matches(cve, CVE) or status not in STATES or urgency not in URGENCY or (
            fixed is not None and (not matches(fixed, VERSION) or fixed == "0")
        ):
            raise ValueError("tracker_row")
        rules.setdefault((release, package), {})[cve] = (status, fixed, urgency)
    return {**result, "scope": scope, "coverage": coverage, "rules": rules}


def evaluate(report, tracker, *, offset=0, group_fixes=False):
    """Match only signed-archive source tuples. Coverage gaps remain explicit."""
    release = release_of(report)
    packages = inventory_rows(report)
    reported_coverage = report.get("inventory", {}).get("packages", {}).get("coverage")
    suppressed = (reported_coverage or {}).get("suppressed")
    total_packages = len(packages) + (suppressed or 0)
    counts = dict.fromkeys(
        ("matched_source", "no_tracker_entry", "unverified_origin", "unknown_source", "separate_backports",
         "other_debian_release"), 0,
    )
    if reported_coverage is not None:
        counts["withheld_by_policy"] = suppressed
    candidates = {}
    known = set() if tracker is None else tracker["coverage"].get(release, set())
    scoped = set() if tracker is None else tracker["scope"].get(release, set())
    for row in packages:
        source, version = row.get("source_package"), row.get("source_version")
        if not row.get("archive_source_match") or not source or not version:
            counts["unverified_origin"] += 1
        elif track(version)[1] == "backports":
            counts["separate_backports"] += 1
        elif "archive_suites" in row and not release_suites(release).intersection(row["archive_suites"]):
            counts["other_debian_release"] += 1
        elif source not in scoped:
            counts["unknown_source"] += 1
        elif source not in known:
            counts["no_tracker_entry"] += 1
        else:
            counts["matched_source"] += 1
            candidates.setdefault((source, version), []).append(row)
    result = []
    totals = dict.fromkeys(("fix_listed", "no_fix_listed", "undetermined"), 0)
    compare_source = None
    try:
        if tracker is not None and candidates:
            compare_source = backend()
            for (source, version), affected in candidates.items():
                for cve, (status, fixed, urgency) in tracker["rules"].get((release, source), {}).items():
                    if status == "undetermined":
                        outcome = "undetermined"
                    elif fixed is not None:
                        if compare(version, fixed) >= 0:
                            continue
                        outcome = "fix_listed"
                    else:
                        outcome = "no_fix_listed"
                    totals[outcome] += 1
                    result.append({"cve": cve, "source_package": source, "installed_source_version": version,
                                   "fix_version": fixed, "status": outcome, "urgency": urgency,
                                   "packages": sorted({row["package"] + ":" + row["arch"] for row in affected})})
    except (OSError, ValueError, SystemError, subprocess.SubprocessError):
        compare_source = None
    unavailable = tracker is None or release is None or not packages or (candidates and compare_source is None)
    if unavailable:
        result.clear()
        totals = dict.fromkeys(totals, 0)
    rank = {"high": 0, "medium": 1, "low": 2, "unimportant": 4}
    result.sort(key=lambda row: (rank.get(row["urgency"], 3), row["status"] != "fix_listed", row["source_package"],
                                 row["cve"]))
    complete = counts["matched_source"] + counts["no_tracker_entry"] == total_packages and totals["undetermined"] == 0
    result_document = {
        "status": "not_available" if unavailable else "ok" if complete else "partial",
        "release": release, "tracker_published_at": tracker["published_at"] if tracker else None,
        "package_count": total_packages, "coverage": counts, "findings": result[offset:offset + MAX_RESULTS],
        "counts": totals, "findings_offset": offset, "omitted_findings": max(0, len(result) - offset - MAX_RESULTS),
        "version_backend": compare_source,
    }
    if group_fixes:
        groups = {}
        for detail in result:
            if detail["status"] != "fix_listed":
                continue
            key = (detail["source_package"], detail["fix_version"])
            group = groups.setdefault(key, {"cves": set(), "packages": set(), "versions": set(), "urgency": detail["urgency"]})
            group["cves"].add(detail["cve"])
            group["packages"].update(detail["packages"])
            group["versions"].add(detail["installed_source_version"])
        result_document["grouped_fixes"] = [
            {"source_package": key[0], "fix_version": key[1], "cve_count": len(group["cves"]),
             "packages": sorted(group["packages"]), "installed_versions": sorted(group["versions"]), "urgency": group["urgency"]}
            for key, group in groups.items()
        ]
    return result_document
