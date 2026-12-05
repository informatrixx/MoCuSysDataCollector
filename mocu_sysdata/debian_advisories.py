"""Match a vetted, locally staged Debian advisory projection to proven versions."""
import re
from datetime import timedelta
from pathlib import Path

from .contracts import ARCH, PACKAGE, VERSION, decode, fields, matches, protected_file, timestamp
from .debian_versions import backend, compare

MAX_FEED = 512 * 1024
MAX_ROWS = 4096
MAX_AGE = timedelta(hours=72)
ADVISORY = r"(?:DSA|DLA)-[0-9]{1,6}-[0-9]{1,3}"


def track(version):
    marker = re.search(r"~bpo([0-9]{1,3})(?:[+.~]|$)", version)
    return (marker[1], "backports") if marker else (None, "base")


def load(path, instant):
    document = decode(protected_file(Path(path), 0, MAX_FEED))
    fields(document, ("schema_version", "verified_at", "rows"))
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise ValueError("advisory_version")
    verified = timestamp(document["verified_at"])
    if not timedelta(0) <= instant - verified < MAX_AGE:
        raise ValueError("advisory_stale")
    rows = document["rows"]
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError("advisory_budget")
    result = {}
    seen = set()
    for row in rows:
        fields(row, ("release", "track", "arch", "package", "advisory", "fixed_version"))
        if any(not matches(row[key], pattern) for key, pattern in (
            ("release", r"[0-9]{1,3}"), ("arch", ARCH), ("package", PACKAGE),
            ("advisory", ADVISORY), ("fixed_version", VERSION),
        )) or row["track"] not in ("base", "backports"):
            raise ValueError("advisory_fields")
        release, name = track(row["fixed_version"])
        if name != row["track"] or (release is not None and release != row["release"]):
            raise ValueError("advisory_suite")
        key = (row["release"], row["track"], row["arch"], row["package"])
        identity = (*key, row["advisory"])
        if identity in seen:
            raise ValueError("advisory_duplicate")
        seen.add(identity)
        result.setdefault(key, []).append(row)
    return result


def affected(report, catalog):
    if backend() is None:
        return
    release = report["legacy"]["os"]["version_id"]
    inventory = report.get("inventory", {}).get("packages", {})
    installed_rows = inventory.get("entries", []) if inventory.get("status") == "ok" else []
    archive_rows = report["legacy"]["apt"]["packages"]
    proven = {(row["package"], row["arch"], row["installed"]) for row in archive_rows}
    for row in installed_rows or archive_rows:
        installed = row["installed"]
        if installed is None:
            continue
        backports_release, suite = track(installed)
        if backports_release is not None and backports_release != release:
            continue
        key = (release, suite, row["arch"], row["package"])
        for advisory in catalog.get(key, ()):
            if compare(installed, advisory["fixed_version"]) < 0:
                result = {"advisory": advisory["advisory"], "package": row["package"], "track": suite,
                          "installed": installed, "fixed_version": advisory["fixed_version"]}
                if (row["package"], row["arch"], installed) not in proven:
                    result["origin_unverified"] = True
                yield result
