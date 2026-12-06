"""Receiver-side coverage for the owner-approved Debian Docker pilot."""
from .contracts import ALIAS, matches, timestamp
from .fleet_contract import MAX_EXPORT_AGE
from .inventory_contract import ACTIVE_DOCKER_DISCOVERY

PROFILE = "debian-docker-v1"
REQUIRED_EXPORTS = {
    "backups": ("outcome", "last_success_at"),
    "docker_containers": ("runtime", "health", "restart_count", "oom_killed"),
    "network_checks": ("dns_ok",),
    "storage_categories": ("allocated_bytes",),
}
OPTIONAL_EXPORTS = {
    "certificates": ("expires_at", "renewal"),
    "debian_support": ("support_until",),
    "docker_engine": ("active",),
    "docker_images": ("scanned_at", "scan_coverage_bp", "fixable_high", "fixable_critical"),
    "docker_storage": ("size_bytes", "referenced"),
    "hardening": ("firewall_input",),
    "ports": ("protocol", "port", "binding"),
}
NATIVE = {
    "services": ("load", "active"),
    "timers": ("last_trigger_at", "job_matches", "last_success_at"),
    "mounts": ("measurement_scope", "read_only", "total_bytes", "free_bytes", "available_bytes"),
    "interfaces": ("state", "carrier"),
}
NOT_APPLICABLE = ("applications", "hardware", "swarm")


def profile_aliases(value):
    if not isinstance(value, dict) or set(value) - (REQUIRED_EXPORTS.keys() | OPTIONAL_EXPORTS.keys()):
        raise ValueError("coverage_aliases")
    for aliases in value.values():
        if not isinstance(aliases, list) or len(aliases) > 16 or not all(matches(alias, ALIAS) for alias in aliases) or (
            len(aliases) != len(set(aliases))
        ):
            raise ValueError("coverage_aliases")
    return value


def indexes_current(report, instant):
    from . import debian_tracker
    from .monitor_assessment import apt_indexes_current

    release = debian_tracker.release_of(report)
    return bool(release and {release, release + "-updates", release + "-security"} <= set(
        report["legacy"]["apt"]["archive_codenames"]
    ) and apt_indexes_current(report, instant))


def approved_policy_current(apt, instant):
    observed = apt.get("observed_at")
    return bool(apt.get("source") == "approved_export" and apt.get("generation_verified") is True and observed and (
        0 <= (instant - timestamp(observed)).total_seconds() < MAX_EXPORT_AGE
    ))


def coverage(report, profile, instant, fresh):
    from .monitor_assessment import observation_index

    rows = []

    def observation(area, alias, requirement, source, fields, row=None, gate=None):
        at = row.get("observed_at") if row else None
        values = row.get("values", row) if row else {}
        missing = [field for field in fields if values.get(field) is None]
        if requirement == "not_applicable":
            reason = "outside_approved_profile"
        elif not alias:
            reason = "profile_alias_missing" if requirement == "required" else "not_configured"
        elif report is None:
            reason = "report_missing"
        elif not row:
            reason = gate or "source_missing"
        elif not fresh or row.get("status") == "stale" or (
            at and not 0 <= (instant - timestamp(at)).total_seconds() < MAX_EXPORT_AGE
        ):
            reason = "stale_source"
        elif gate:
            reason = gate
        elif row.get("status") not in ("ok", "partial"):
            reason = row.get("status", "source_missing")
        elif missing:
            reason = "required_fields_missing"
        else:
            reason = "observed"
        rows.append({"area": area, "alias": alias, "requirement": requirement,
                     "observed_at": at, "source": row.get("source", source) if row else source,
                     "required_fields": list(fields), "missing_fields": missing,
                     "collection_status": row.get("status", "not_configured") if row else "not_configured",
                     "coverage_status": "available" if reason == "observed" else (
                         "not_applicable" if requirement == "not_applicable" else "unknown"
                     ), "reason": reason})

    data = report or {}
    for area, fields in NATIVE.items():
        by_alias = observation_index(data, area)
        aliases = profile[area]
        for alias in sorted(aliases) if aliases else [None]:
            row = by_alias.get(alias, {})
            gate = None
            if area == "mounts" and row.get("measurement_scope") != "host":
                gate = "host_scope_unverified"
            observation(area, alias, "required", "systemd" if area in ("services", "timers") else "kernel",
                        fields, row, gate)
    for requirement, groups in (("required", REQUIRED_EXPORTS), ("optional", OPTIONAL_EXPORTS)):
        for area, fields in groups.items():
            aliases = profile["coverage_aliases"].get(area, [])
            if area == "network_checks":
                aliases = set(aliases) | set(profile["network_checks"])
            if area == "docker_containers":
                aliases = docker_aliases(data, aliases, instant)
            by_alias = {row["alias"]: row for row in data.get("modules", {}).get(area, {}).get("records", [])}
            for alias in sorted(aliases) if aliases else [None]:
                row = by_alias.get(alias)
                gate = None
                if row and area == "docker_images":
                    scanned = row["values"]["scanned_at"]
                    if scanned and not 0 <= (instant - timestamp(scanned)).total_seconds() < MAX_EXPORT_AGE:
                        gate = "scan_stale"
                observation(area, alias, requirement, "export", fields, row, gate)

    monitoring = data.get("monitoring", {})
    system = monitoring.get("system")
    observation("system", "system", "required", "kernel",
                ("samples", "window_seconds", "cpu_samples", "cpu_window_seconds"), system,
                None if system and system.get("daily_coverage") == "sufficient" else "insufficient_daily_history")
    apt = monitoring.get("apt")
    apt_current = bool(report and indexes_current(report, instant))
    apt_reason = "index_freshness_unverified" if not apt_current else "effective_policy_unavailable" if (
        not approved_policy_current(apt or {}, instant)
    ) else "policy_incomplete" if apt["status"] != "ok" else None
    observation("apt", "apt", "required", "approved_export", ("evaluated_count", "installed_count"), apt, apt_reason)

    packages = data.get("inventory", {}).get("packages", {})
    package_coverage = packages.get("coverage", {})
    snapshot_reason = data.get("inventory_reference_status")
    # Snapshots are weekly by design, so daily-source freshness does not apply.
    observation("packages", "packages", "required", "signed_archive", ("installed", "suppressed"),
                {**package_coverage, "status": packages.get("status", "not_configured")},
                "inventory_" + snapshot_reason if snapshot_reason != "available" and snapshot_reason else (
                    "identities_withheld" if package_coverage.get("suppressed") else None
                ))
    if packages.get("observed_at"):
        rows[-1]["observed_at"] = packages["observed_at"]
    reboot = data.get("legacy", {}).get("reboot", {})
    observation("reboot", "reboot", "optional", "configured_marker", ("marker_present",),
                {**reboot, "observed_at": data.get("collected_at")} if reboot else None,
                "marker_absent_or_unavailable" if reboot.get("status") != "ok" else None)
    for area in NOT_APPLICABLE:
        observation(area, None, "not_applicable", None, ())
    return {"profile": PROFILE, "required_complete": all(
        row["coverage_status"] == "available" for row in rows if row["requirement"] == "required"
    ), "areas": rows}


def docker_aliases(report, configured, instant):
    docker = report.get("inventory", {}).get("docker", {})
    snapshot = docker.get("snapshot") or {}
    if docker.get("status") == "partial" and snapshot.get("discovery") == ACTIVE_DOCKER_DISCOVERY and (
        0 <= (instant - timestamp(snapshot["observed_at"])).total_seconds() < MAX_EXPORT_AGE
    ):
        return sorted(set(configured) | {row["alias"] for row in snapshot["containers"]})
    return sorted(configured)


def docker_state(report, alias, instant):
    docker = report["inventory"]["docker"]
    snapshot = docker.get("snapshot") or {}
    fresh = docker.get("status") == "partial" and snapshot.get("discovery") in ("approved_cgroup_v2", ACTIVE_DOCKER_DISCOVERY) and (
        0 <= (instant - timestamp(snapshot["observed_at"])).total_seconds() < MAX_EXPORT_AGE
    )
    observed = next((row for row in snapshot.get("containers", []) if row["alias"] == alias), None) if fresh else None
    runtime = next((row for row in report["modules"]["docker_containers"]["records"] if row["alias"] == alias
                    and row["observed_at"] and row["status"] in ("ok", "partial")
                    and 0 <= (instant - timestamp(row["observed_at"])).total_seconds() < MAX_EXPORT_AGE), None)
    values = runtime["values"] if runtime else {}
    discovery = observed["state"] if observed else "unknown"
    if values.get("runtime") in ("stopped", "dead") and discovery == "populated_cgroup":
        # Separate sources can observe opposite sides of a transition.
        runtime_state = "conflicting_observations"
    else:
        runtime_state = values.get("runtime") or "unknown"
    return {"alias": alias, "resource_state": discovery, "resource_observed_at": snapshot["observed_at"] if observed else None,
            "runtime": runtime_state, "runtime_observed_at": runtime["observed_at"] if runtime else None,
            **{name: values.get(name) for name in ("health", "restart_count", "oom_killed", "exit_status", "started_at")}}


def storage_history(reports, aliases, instant):
    from datetime import timedelta

    result = []
    for alias in aliases:
        points = []
        category = None
        for report in reports:
            row = next((row for row in report["modules"]["storage_categories"]["records"] if row["alias"] == alias), None)
            if row is None or row["status"] != "ok" or row["observed_at"] is None:
                break
            values = row["values"]
            if values["category"] is None or values["allocated_bytes"] is None:
                break
            if category is None:
                category = values["category"]
            if category != values["category"]:
                break
            observed = timestamp(row["observed_at"])
            if not points and not timedelta(0) <= instant - observed < timedelta(seconds=MAX_EXPORT_AGE):
                break
            if points and not timedelta(hours=6) <= timestamp(points[-1]["observed_at"]) - observed <= timedelta(hours=54):
                break
            points.append({"observed_at": row["observed_at"], "allocated_bytes": values["allocated_bytes"]})
        delta = points[0]["allocated_bytes"] - points[-1]["allocated_bytes"] if len(points) >= 3 else None
        result.append({"alias": alias, "category": category, "points": list(reversed(points)), "change_bytes": delta,
                       "status": "observed" if delta is not None else "insufficient_history"})
    return result
