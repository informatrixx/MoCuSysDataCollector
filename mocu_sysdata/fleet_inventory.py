"""Installed package identities and a protected Docker observation export."""
import subprocess
from pathlib import Path

from .collectors import run_worker
from .contracts import decode, now, protected_file, timestamp, validate
from .fleet_contract import MAX_EXPORT_AGE
from .inventory_contract import (
    ACTIVE_DOCKER_DISCOVERY, COMPONENTS, DOCKER_SCOPE, MAX_DOCKER_EXPORT, MAX_INVENTORY_REPORT, MAX_PACKAGES,
    PACKAGE_ROW, PUBLIC_POLICY, check_docker_discovery,
)

DOCKER_EXPORT = Path("/run/mocu-fleet-docker/docker-inventory.json")
DOCKER_ACTIVE_EXPORT = DOCKER_EXPORT.with_name("docker-active-inventory.json")
DOCKER_ROLE_EXPORT = DOCKER_EXPORT.with_name("docker-role-inventory.json")
QUERY_FORMAT = (
    "${db:Status-Status}\t${Package}\t${Architecture}\t${Version}\t${source:Package}\t${source:Version}\n"
)
OTHER_DPKG_STATES = frozenset({
    "not-installed", "config-files", "half-installed", "unpacked", "half-configured",
    "triggers-awaited", "triggers-pending",
})


def parse_packages(data, *, include_selection=False):
    installed = {}
    for line in data.decode("ascii").splitlines():
        selection = None
        if include_selection:
            selection, separator, line = line.partition("\t")
            if not separator or selection not in ("unknown", "install", "hold", "deinstall", "purge"):
                raise ValueError("dpkg_selection")
        status, package, arch, version, source, source_version = line.split("\t")
        if status != "installed":
            if status in OTHER_DPKG_STATES:
                continue
            raise ValueError("dpkg_status")
        row = {"package": package, "arch": arch, "installed": version,
               "source_package": source, "source_version": source_version}
        validate(row, PACKAGE_ROW)
        if selection is not None:
            row["selection"] = selection
        key = (package, arch)
        if key in installed:
            raise ValueError("dpkg_duplicate")
        installed[key] = row
        if len(installed) > MAX_PACKAGES:
            raise ValueError("dpkg_inventory_limit")
    return [installed[key] for key in sorted(installed)]


def read_packages(*, include_selection=False):
    query = "${db:Status-Want}\t" + QUERY_FORMAT if include_selection else QUERY_FORMAT
    with subprocess.Popen(
        ["/usr/bin/dpkg-query", "--show", "--showformat", query],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            data = process.stdout.read(MAX_INVENTORY_REPORT + 1)
            if len(data) > MAX_INVENTORY_REPORT or process.wait():
                raise ValueError("dpkg_inventory_failed")
            return parse_packages(data, include_selection=include_selection)
        finally:
            if process.poll() is None:
                process.kill()


def docker_snapshot(instant, roles=None, *, all_active=False):
    try:
        path = DOCKER_ACTIVE_EXPORT if all_active else DOCKER_EXPORT if roles is None else DOCKER_ROLE_EXPORT
        snapshot = decode(protected_file(path, 0, MAX_DOCKER_EXPORT))
        validate(snapshot, DOCKER_SCOPE)
        check_docker_discovery(snapshot)
        if all_active and snapshot["discovery"] != ACTIVE_DOCKER_DISCOVERY:
            return "error", None
        if not all_active and roles is not None and (snapshot["discovery"] != "approved_cgroup_v2"
                                                     or {row["alias"] for row in snapshot["containers"]} - set(roles)):
            return "error", None
        age = (instant - timestamp(snapshot["observed_at"])).total_seconds()
        if age < -300:
            return "error", None
        return ("stale" if age >= MAX_EXPORT_AGE else "partial"), snapshot
    except FileNotFoundError:
        return "not_available", None
    except (OSError, ValueError, RecursionError):
        return "error", None


def approved_packages(rows, archive_sources, vendor_sources):
    debian = {tuple(entry[:5]): entry[5] for entry in archive_sources}
    vendors = {tuple(entry) for entry in vendor_sources}
    approved = []
    for row in rows:
        key = tuple(row[name] for name in ("package", "arch", "installed", "source_package", "source_version"))
        if suites := debian.get(key):
            approved.append({**row, "public_origin": "debian", "archive_source_match": True, "archive_suites": suites})
        elif key in vendors and row["package"] == "nodejs":
            approved.append({**row, "public_origin": "nodesource", "archive_source_match": False})
    return approved


def collect_inventory(packages_requested, docker_requested, archive_sources=(), nodesource=False, docker_roles=None, *, docker_all_active=False):
    observed_at = now()
    rows, approved = None, []
    if packages_requested or docker_requested:
        try:
            rows = run_worker("package_inventory", None, 25)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    if rows is not None:
        vendor = ()
        if nodesource and any(row["package"] == "nodejs" for row in rows):
            try:
                vendor = run_worker("nodesource_inventory", None, 15)
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        approved = approved_packages(rows, archive_sources, vendor)
    components = [row for row in approved if row["package"] in COMPONENTS] if docker_requested else []
    status, snapshot = ("not_configured", None)
    if docker_requested:
        status, snapshot = docker_snapshot(timestamp(observed_at), docker_roles, all_active=docker_all_active)
    if not packages_requested:
        packages = {"status": "not_configured", "observed_at": None, "count": 0, "entries": []}
    else:
        installed = len(rows) if rows is not None else None
        suppressed = installed - len(approved) if installed is not None else None
        state = "not_available" if installed is None else "partial" if suppressed else "ok"
        packages = {"status": state, "observed_at": observed_at, "count": len(approved), "entries": approved,
                    "coverage": {"policy": PUBLIC_POLICY, "installed": installed, "suppressed": suppressed}}
    return {"packages": packages, "docker": {"status": status, "installed_components": components, "snapshot": snapshot}}
