"""Observations from local, explicitly selected sources."""
import os
import re
import signal
import subprocess
import sys
import uuid
from pathlib import Path

from .contracts import ARCH, MAX_REPORT, decode, encode, fields, matches, now, protected_file, timestamp, validate
from .debian_apt import read_apt

LOCAL_FILESYSTEMS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "bcachefs", "tmpfs"}
EMPTY_APT = {"status": "error", "archive_codenames": [], "packages": [], "truncated": False}
EMPTY_KERNEL = {"status": "error", "running": None, "installed": [], "truncated": False}


def read_os():
    report = {"status": "error", "id": None, "version_id": None, "arch": None}
    try:
        # os-release allows shell syntax in values. Read only the two literal fields needed.
        with open("/etc/os-release", "rb") as source:
            raw = source.read(16385)
        if len(raw) > 16384:
            return report
        if not re.search(rb'^ID=(?:"debian"|debian)$', raw, re.MULTILINE):
            return report
        version = re.search(rb'^VERSION_ID=(?:"([0-9]{1,3})"|([0-9]{1,3}))$', raw, re.MULTILINE)
        report["id"] = "debian"
        if version:
            report["version_id"] = (version[1] or version[2]).decode("ascii")
        architecture = subprocess.run(
            ["/usr/bin/dpkg", "--print-architecture"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=False,
        )
        value = architecture.stdout.decode("ascii").strip()
        if architecture.returncode == 0 and matches(value, ARCH):
            report["arch"] = value
        report["status"] = "ok" if report["version_id"] and report["arch"] else "partial"
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return report


def mount_entries(paths, table="/proc/self/mountinfo", *, flags=False):
    allowed = set(paths)
    found = {}
    with open(table, encoding="utf-8", errors="surrogateescape") as mounts:
        remaining = 2 * 1024 * 1024
        while line := mounts.readline(min(remaining, 65536)):
            remaining -= len(line)
            if remaining <= 0 or not line.endswith("\n"):
                raise ValueError("mount_table_limit")
            mount, separator, filesystem = line.partition(" - ")
            parts = mount.split()
            if not separator or len(parts) < 6:
                continue
            path = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), parts[4])
            if path in allowed:
                filesystem_parts = filesystem.split(maxsplit=2)
                if len(filesystem_parts) != 3:
                    raise ValueError("mount_table_entry")
                entry = (parts[0], parts[2], filesystem_parts[0])
                if flags:
                    read_only = "ro" in parts[5].split(",") or "ro" in filesystem_parts[2].strip().split(",")
                    entry = (*entry, read_only)
                found.setdefault(path, []).append(entry)
    return found


def local_mounts(paths, *, include_types=False):
    mounts = {path: entries[0][2] for path, entries in mount_entries(paths).items()
              if len(entries) == 1 and entries[0][2] in LOCAL_FILESYSTEMS}
    return mounts if include_types else set(mounts)


def read_disks(configured):
    mounts = local_mounts(configured.values()) if configured else set()
    rows = []
    for alias, path in sorted(configured.items()):
        row = dict(alias=alias, status="not_available", total_bytes=None, available_bytes=None,
                   total_inodes=None, free_inodes=None)
        try:
            if path in mounts and os.path.realpath(path) == path:
                numbers = os.statvfs(path)
                counts = {
                    "total_bytes": numbers.f_blocks * numbers.f_frsize,
                    "available_bytes": numbers.f_bavail * numbers.f_frsize,
                    "total_inodes": numbers.f_files,
                    "free_inodes": numbers.f_favail,
                }
                row["status"] = "ok"
                row.update({field: value if 0 <= value < 2**63 else None for field, value in counts.items()})
                if not numbers.f_files:
                    row.update(total_inodes=None, free_inodes=None)
        except OSError:
            row["status"] = "error"
        rows.append(row)
    return rows


def protected_observation(spec, parser):
    if spec is None:
        return "not_configured", None
    try:
        return "ok", parser(spec)
    except FileNotFoundError:
        return "not_available", None
    except (OSError, ValueError, RecursionError):
        return "error", None


def read_export(spec, keys):
    value = decode(protected_file(spec["path"], spec["uid"]))
    fields(value, ("schema_version", *keys))
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise ValueError("export_version")
    return value


def apt_evidence(spec):
    result = read_export(spec, ("updated_at",))
    timestamp(result["updated_at"])
    return result["updated_at"]


def reboot_marker(spec):
    protected_file(spec["path"], spec["uid"], read=False)
    return True


def backup_export(spec):
    result = read_export(spec, ("observed_at", "outcome", "last_success_at"))
    observed_at = timestamp(result["observed_at"])
    if result["outcome"] not in ("success", "failure", "running"):
        raise ValueError("outcome")
    last_success = result["last_success_at"]
    if last_success is not None and timestamp(last_success) > observed_at:
        raise ValueError("timestamp_order")
    return {key: result[key] for key in ("observed_at", "outcome", "last_success_at")}


def docker_export(spec, configured):
    result = read_export(spec, ("image", "platform", "observed_at", "runtime"))
    timestamp(result["observed_at"])
    if result["image"] != configured["image"] or result["platform"] != configured["platform"]:
        raise ValueError("service_binding")
    if result["runtime"] not in ("running", "stopped"):
        raise ValueError("runtime")
    return {key: result[key] for key in ("observed_at", "runtime")}


def section(key, rows, available=("ok",)):
    count = sum(row["status"] in available for row in rows)
    status = "not_configured"
    if rows:
        status = "ok" if count == len(rows) else "partial" if count else "not_available"
    return {"status": status, key: rows, "truncated": False}


def run_worker(name, options, timeout):
    with subprocess.Popen(
        [sys.executable, "-B", "-m", "mocu_sysdata.worker", name],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        cwd=Path(__file__).resolve().parent.parent,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, start_new_session=True,
    ) as worker:
        try:
            result, _ = worker.communicate(encode(options), timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(worker.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            worker.communicate()
            raise
        limit = 512 * 1024
        if name == "package_inventory" or name == "apt" and isinstance(options, dict) and options.get("source_matches"):
            from .inventory_contract import MAX_INVENTORY_REPORT
            limit = MAX_INVENTORY_REPORT
        if worker.returncode != 0 or len(result) > limit:
            raise ValueError("worker_result")
        return decode(result)


def collect(config, *, apt_details=False, official_apt_only=False, apt_source_matches=False, apt_monitor_policy=False, apt_policy_proofs=False, fleet_budget=False):
    report = {"schema_version": 1, "report_id": str(uuid.uuid4()), "host_id": config["host_id"],
              "collected_at": now(), "environment": config["environment"], "issues": []}
    report["os"] = read_os()
    apt_evidence_details = {}
    try:
        if report["os"]["id"] == "debian":
            options = {"codenames": config["apt_codenames"]} if apt_details else config["apt_codenames"]
            if apt_details and official_apt_only:
                options["official_only"] = True
            if apt_details and apt_source_matches:
                options["source_matches"] = True
            if apt_details and apt_policy_proofs:
                options["policy_proofs"] = True
            if apt_details and apt_monitor_policy:
                options["monitor_policy"] = True
            apt, kernel, *extra = run_worker("apt", options, 65)
            if extra:
                apt_evidence_details = extra[0]
        else:
            apt, kernel = EMPTY_APT.copy(), EMPTY_KERNEL.copy()
    except (OSError, ValueError, subprocess.SubprocessError):
        apt, kernel = EMPTY_APT.copy(), EMPTY_KERNEL.copy()

    evidence, updated_at = protected_observation(config["apt_success"], apt_evidence)
    apt.update(index_updated_at=updated_at, index_evidence_status=evidence)
    report.update(apt=apt, kernel=kernel)

    marker_status, present = protected_observation(config["reboot_marker"], reboot_marker)
    report["reboot"] = {
        "status": marker_status, "marker_present": False if marker_status == "not_available" else present,
    }
    try:
        disks = run_worker("disk", config["filesystems"], 15) if config["filesystems"] else []
    except (OSError, ValueError, subprocess.SubprocessError):
        disks = [dict(alias=alias, status="error", total_bytes=None, available_bytes=None,
                      total_inodes=None, free_inodes=None) for alias in sorted(config["filesystems"])]
    report["disk"] = section("filesystems", disks)

    backups = []
    for alias, spec in sorted(config["backup"].items()):
        status, data = protected_observation(spec, backup_export)
        backups.append({"alias": alias, "status": status, "observed_at": None,
                        "last_success_at": None, "outcome": None, **(data or {})})
    report["backup"] = section("jobs", backups)

    services = []
    for alias, service in sorted(config["docker"].items()):
        status, data = protected_observation(service["export"], lambda spec: docker_export(spec, service))
        services.append({"alias": alias, "status": "configured" if status == "not_configured" else status,
                         "observed_at": None, "runtime": None, **(data or {})})
    report["docker"] = section("services", services, ("configured", "ok"))

    for name in ("os", "apt", "kernel", "reboot", "disk", "backup", "docker"):
        status = report[name]["status"]
        if status in ("error", "not_available", "partial") and not (
            name == "reboot" and report["reboot"]["marker_present"] is False
        ):
            report["issues"].append("apt_sources_missing" if name == "apt" and status != "error"
                                    else f"{name}_unavailable")
    if evidence not in ("ok", "not_configured"):
        report["issues"].append("apt_evidence_unavailable")

    # Preserve the report and component metadata when the byte budget is exhausted.
    for name, key in (("apt", "packages"), ("kernel", "installed"), ("docker", "services"),
                      ("backup", "jobs"), ("disk", "filesystems")):
        rows = report[name][key]
        while not fleet_budget and rows and len(encode(report)) > MAX_REPORT:
            rows.pop()
            report[name]["truncated"] = True
    validate(report)
    return (report, apt_evidence_details) if apt_details else report
