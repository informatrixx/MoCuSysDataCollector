"""Installed package identities and a protected Docker observation export."""
import subprocess
from pathlib import Path

from .collectors import run_worker
from .contracts import decode, now, protected_file, timestamp, validate
from .fleet_contract import MAX_EXPORT_AGE
from .inventory_contract import COMPONENTS, DOCKER_SCOPE, MAX_DOCKER_EXPORT, MAX_INVENTORY_REPORT, MAX_PACKAGES, PACKAGE_ROW

DOCKER_EXPORT = Path("/run/mocu-fleet-docker/docker-inventory.json")
QUERY_FORMAT = (
    "${db:Status-Status}\t${Package}\t${Architecture}\t${Version}\t${source:Package}\t${source:Version}\n"
)
OTHER_DPKG_STATES = frozenset({
    "not-installed", "config-files", "half-installed", "unpacked", "half-configured",
    "triggers-awaited", "triggers-pending",
})


def parse_packages(data):
    installed = {}
    for line in data.decode("ascii").splitlines():
        status, package, arch, version, source, source_version = line.split("\t")
        if status != "installed":
            if status in OTHER_DPKG_STATES:
                continue
            raise ValueError("dpkg_status")
        row = {"package": package, "arch": arch, "installed": version,
               "source_package": source, "source_version": source_version}
        validate(row, PACKAGE_ROW)
        key = (package, arch)
        if key in installed:
            raise ValueError("dpkg_duplicate")
        installed[key] = row
        if len(installed) > MAX_PACKAGES:
            raise ValueError("dpkg_inventory_limit")
    return [installed[key] for key in sorted(installed)]


def read_packages():
    with subprocess.Popen(
        ["/usr/bin/dpkg-query", "--show", "--showformat", QUERY_FORMAT],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            data = process.stdout.read(MAX_INVENTORY_REPORT + 1)
            if len(data) > MAX_INVENTORY_REPORT or process.wait():
                raise ValueError("dpkg_inventory_failed")
            return parse_packages(data)
        finally:
            if process.poll() is None:
                process.kill()


def docker_snapshot(instant):
    try:
        snapshot = decode(protected_file(DOCKER_EXPORT, 0, MAX_DOCKER_EXPORT))
        validate(snapshot, DOCKER_SCOPE)
        age = (instant - timestamp(snapshot["observed_at"])).total_seconds()
        if age < -300:
            return "error", None
        return ("stale" if age >= MAX_EXPORT_AGE else "partial"), snapshot
    except FileNotFoundError:
        return "not_available", None
    except (OSError, ValueError, RecursionError):
        return "error", None


def collect_inventory(packages_requested, docker_requested, archive_sources=()):
    rows = run_worker("package_inventory", None, 25) if packages_requested or docker_requested else []
    if packages_requested:
        verified = {tuple(entry[:5]): entry[5] if len(entry) > 5 else None for entry in archive_sources}
        for row in rows:
            key = tuple(row[key] for key in (
                "package", "arch", "installed", "source_package", "source_version",
            ))
            row["archive_source_match"] = key in verified
            if verified.get(key):
                row["archive_suites"] = verified[key]
    observed_at = now()
    components = [row for row in rows if row["package"] in COMPONENTS] if docker_requested else []
    status, snapshot = docker_snapshot(timestamp(observed_at)) if docker_requested else ("not_configured", None)
    return {
        "packages": {"status": "ok" if packages_requested else "not_configured",
                     "observed_at": observed_at if packages_requested else None,
                     "count": len(rows) if packages_requested else 0, "entries": rows if packages_requested else []},
        "docker": {"status": status, "installed_components": components, "snapshot": snapshot},
    }
