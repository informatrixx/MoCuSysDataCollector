"""Closed fleet contracts shared by producers, collector and receiver."""
from datetime import timedelta

from .contracts import ALIAS, SCHEMA as V1, UTC_TIME, encode, timestamp, validate

MAX_REPORT = 64 * 1024
MAX_ROWS = 16
MAX_EXPORT_AGE = 36 * 3600
MAX_EXPORTS = 64
STATES = ("ok", "not_configured", "not_available", "unsupported", "stale", "partial", "truncated", "error")
SOURCES = ("kernel", "systemd", "export", "apt", "collector")
ERRORS = ("missing", "unsupported", "bad_export", "read_failed", "deadline", "counter_reset", "budget",
          "incomplete", "clock", "expired", "snapshot", "source_limit")


def enum(*values):
    return {"enum": list(values)}


def integer(maximum=2**63 - 1, minimum=0):
    return {"type": "integer", "minimum": minimum, "maximum": maximum}


def string(pattern, maximum):
    return {"type": "string", "pattern": pattern, "maxLength": maximum}


def nullable(rule):
    if "enum" in rule:
        return enum(*rule["enum"], None)
    return {**rule, "type": [rule["type"], "null"]}


def obj(**properties):
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


def array(rule, maximum):
    return {"type": "array", "items": rule, "maxItems": maximum}


COUNT = integer()
SIGNED = integer(2**63 - 1, -(2**63))
BOOL = {"type": "boolean"}
STAMP = {**string(UTC_TIME, 20), "format": "date-time"}
ALIAS_RULE = string(ALIAS, 32)
FINGERPRINT = string(r"[A-F0-9]{40}", 40)
VERSION_RULE = string(r"[0-9]{1,6}(\.[0-9]{1,6}){1,3}", 27)
SYSTEM_STATES = enum("active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance")
RESULT = enum("success", "failure", "running", "skipped")
PRESSURE = ("cpu", "memory", "io")

# The fields are also the source of the published schema. Values are scalar, exact and nullable.
METRICS = {
    "system": {
        "logical_cpus": integer(1048576), "online_load_1_milli": COUNT, "uptime_seconds": COUNT,
        "cpu_busy_bp": integer(10000), "cpu_iowait_bp": integer(10000),
        "memory_total_bytes": COUNT, "memory_available_bytes": COUNT, "swap_total_bytes": COUNT,
        "swap_free_bytes": COUNT, "swap_pages_in": COUNT, "swap_pages_out": COUNT, "oom_kills": COUNT,
        **{f"{kind}_{mode}_pressure_bp": integer(10000) for kind in PRESSURE for mode in ("some", "full")},
        "cpu_samples": integer(96), "cpu_min_bp": integer(10000), "cpu_max_bp": integer(10000),
        "cpu_mean_bp": integer(10000),
    },
    "apt_indexes": {
        "date": STAMP, "valid_until": STAMP, "security": BOOL,
        "unproven_installed_count": COUNT, "clock_synchronized": BOOL,
    },
    "disk": {
        "total_bytes": COUNT, "free_bytes": COUNT, "available_bytes": COUNT,
        "total_inodes": COUNT, "free_inodes": COUNT, "read_only": BOOL,
        "filesystem": enum("ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "bcachefs", "tmpfs"),
    },
    "storage_categories": {
        "category": enum("journal", "logs", "package_cache", "container_data", "backups"), "allocated_bytes": COUNT,
        "owner_approved_candidate": BOOL, "backup_verified": BOOL, "retention_met": BOOL,
    },
    "interfaces": {
        "state": enum("up", "down", "unknown", "dormant", "lowerlayerdown", "testing", "notpresent"),
        "carrier": BOOL, "mtu": integer(1048576), "rx_bytes": COUNT, "tx_bytes": COUNT, "rx_drops": COUNT,
        "tx_drops": COUNT, "rx_errors": COUNT, "tx_errors": COUNT, "rx_bytes_per_second": COUNT,
        "tx_bytes_per_second": COUNT,
    },
    "services": {
        "active_state": SYSTEM_STATES, "restart_count": COUNT, "exit_status": integer(255),
        "last_trigger_at": STAMP, "next_trigger_at": STAMP, "enablement": enum("enabled", "disabled", "static", "masked"),
        "memory_current_bytes": COUNT, "cpu_usage_nsec": COUNT, "tasks_current": COUNT,
    },
    "events": {
        "oom_kills": COUNT, "io_errors": COUNT, "filesystem_errors": COUNT, "crashes": COUNT, "auth_failures": COUNT,
    },
    "backups": {
        "outcome": RESULT, "last_success_at": STAMP, "duration_seconds": COUNT, "size_bytes": COUNT,
        "interval_seconds": COUNT, "retention_seconds": COUNT, "integrity": RESULT, "last_restore_success_at": STAMP,
    },
    "docker_engine": {
        "active": BOOL, "rootless": BOOL, "userns": BOOL, "cgroup_version": enum(1, 2),
        "storage_driver": enum("overlay2", "overlayfs", "btrfs", "zfs", "vfs", "fuse-overlayfs"),
        "docker_version": VERSION_RULE, "containerd_version": VERSION_RULE, "runc_version": VERSION_RULE,
    },
    "docker_containers": {
        "replicas": COUNT, "runtime": enum("running", "stopped", "restarting", "paused", "created", "dead"),
        "health": enum("healthy", "unhealthy", "starting", "none"), "restart_count": COUNT, "oom_killed": BOOL,
        "oom_kills": COUNT,
        "exit_status": integer(255), "started_at": STAMP, "finished_at": STAMP,
        "cpu_usage_nsec": COUNT, "memory_bytes": COUNT, "pids": COUNT, "io_read_bytes": COUNT,
        "io_write_bytes": COUNT, "rx_bytes": COUNT, "tx_bytes": COUNT, "cpu_quota_us": COUNT, "cpu_period_us": COUNT,
        "memory_limit_bytes": COUNT, "pid_limit": COUNT, "memory_limited": BOOL, "pids_limited": BOOL,
        "throttled_nsec": COUNT, "memory_pressure_bp": integer(10000),
        "privileged": BOOL, "runs_as_root": BOOL, "additional_capability_count": integer(128),
        "readonly_rootfs": BOOL, "apparmor": BOOL, "selinux": BOOL, "seccomp": BOOL, "host_pid": BOOL, "host_ipc": BOOL,
        "host_network": BOOL, "docker_socket_mount": BOOL, "system_bind_mount_count": COUNT, "network_count": COUNT,
        "ipv6": BOOL, "restart_policy": enum("none", "always", "unless_stopped", "on_failure"),
        "healthcheck": BOOL, "log_driver": enum("none", "json_file", "local", "journald", "other"),
        "log_rotation": BOOL,
    },
    "docker_storage": {
        "kind": enum("writable_layer", "log", "image", "volume", "build_cache"), "size_bytes": COUNT,
        "referenced": BOOL, "age_class": enum("week", "month", "older"), "owner_approved_candidate": BOOL,
        "backup_verified": BOOL, "retention_met": BOOL,
    },
    "docker_images": {
        "digest": string(r"sha256:[a-f0-9]{64}", 71), "update_available": BOOL, "scanned_at": STAMP,
        "scan_coverage_bp": integer(10000), "fixable_high": COUNT, "fixable_critical": COUNT,
    },
    "swarm": {
        "desired_replicas": COUNT, "running_replicas": COUNT, "failed_tasks": COUNT, "nodes_ready": COUNT,
        "quorum": BOOL, "update_state": enum("updating", "completed", "paused", "rollback", "none"),
    },
    "hardware": {
        "health": enum("passed", "failed", "unknown"), "temperature_millicelsius": integer(200000, -50000),
        "media_errors": COUNT, "io_errors": COUNT, "raid_degraded": BOOL, "thinpool_used_bp": integer(10000),
        "filesystem_errors": COUNT, "scrub": RESULT, "last_scrub_at": STAMP,
    },
    "network_checks": {
        "bond_up": BOOL, "dns_ok": BOOL, "default_route": BOOL, "clock_synchronized": BOOL,
        "reachable": BOOL, "latency_microseconds": COUNT, "external_reachability_verified": BOOL,
    },
    "ports": {
        "protocol": enum("tcp", "udp"), "family": enum("ipv4", "ipv6"), "port": integer(65535, 1),
        "binding": enum("loopback", "restricted", "all"), "docker_published": BOOL,
    },
    "hardening": {
        "firewall_input": enum("accept", "drop", "reject"), "forward_policy": enum("accept", "drop", "reject"),
        "docker_forward_filter_verified": BOOL, "ssh_password_login": BOOL, "ssh_root_login": BOOL,
        "automatic_updates": BOOL, "log_rotation": BOOL, "runs_as_root": BOOL, "sandbox_profile": BOOL,
        "mount_nosuid": BOOL, "mount_nodev": BOOL, "mount_noexec": BOOL,
    },
    "certificates": {"expires_at": STAMP, "renewal": RESULT, "trusted": BOOL},
    "applications": {
        "profile": enum("web", "database", "mail", "vpn", "hypervisor"), "requests": COUNT, "errors": COUNT,
        "connections": COUNT, "queue_depth": COUNT, "oldest_queue_seconds": COUNT, "replication_ok": BOOL,
        "healthy": BOOL, "load_bp": integer(10000),
    },
    "debian_support": {
        "support_until": STAMP, "advisory_matches": COUNT, "unsupported_packages": COUNT, "restart_pending": BOOL,
        "apt_failures": COUNT, "dependency_blocks": COUNT, "advisory_coverage_verified": BOOL,
    },
}
NATIVE = ("system", "apt_indexes", "disk", "interfaces", "services")
VALUE_SCHEMAS = {name: obj(**{key: nullable(rule) for key, rule in rules.items()}) for name, rules in METRICS.items()}
SCHEMAS = {}
EXPORT_SCHEMAS = {}
for name, values in VALUE_SCHEMAS.items():
    record = obj(alias=ALIAS_RULE, status=enum(*STATES), source=enum(*SOURCES),
                 observed_at=nullable(STAMP), window_seconds=nullable(integer(604800)),
                 values=values, expected=values, issues=array(enum(*ERRORS), 8))
    SCHEMAS[name] = obj(status=enum(*STATES), omitted=COUNT, records=array(record, MAX_ROWS))
    EXPORT_SCHEMAS[name] = obj(schema_version=enum(2), observed_at=STAMP, window_seconds=integer(604800), values=values)

SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "MoCuSysDataCollector status report v2",
    **obj(
        schema_version=enum(2), host_id=ALIAS_RULE, report_id=V1["properties"]["report_id"],
        collected_at=STAMP, environment=enum("sandbox", "production"),
        legacy={key: value for key, value in V1.items() if not key.startswith("$") and key != "title"},
        modules=obj(**SCHEMAS),
    ),
}


def values_for(module, values=None):
    raw = {} if values is None else values
    if not isinstance(raw, dict) or set(raw) - METRICS[module].keys():
        raise ValueError("metric_fields")
    normalized = dict.fromkeys(METRICS[module]) | raw
    validate(normalized, VALUE_SCHEMAS[module])
    return normalized


def missing_expected_fields(values, expected):
    return sorted(key for key, target in expected.items() if target is not None and values.get(key) is None)


def record(module, alias, status, source, *, at=None, window=None, values=None, expected=None, issues=()):
    return {
        "alias": alias, "status": status, "source": source, "observed_at": at, "window_seconds": window,
        "values": values_for(module, values), "expected": values_for(module, expected), "issues": list(issues),
    }


def section(records=(), status=None, omitted=0):
    rows = sorted(records, key=lambda row: row["alias"])
    kinds = {row["status"] for row in rows}
    return {
        "status": status or ("truncated" if omitted or len(rows) > MAX_ROWS else
                             "not_configured" if not rows else next(iter(kinds)) if len(kinds) == 1 else "partial"),
        "omitted": omitted + max(0, len(rows) - MAX_ROWS), "records": rows[:MAX_ROWS],
    }


def report_schema(version):
    if type(version) is not int:
        raise ValueError("schema_version")
    if version == 2:
        return SCHEMA
    if version != 3:
        raise ValueError("schema_version")
    from .inventory_contract import INVENTORY
    from .monitoring_contract import MONITORING
    from .report_delivery import DELIVERY
    from .surface_contract import BUILDS, IMAGE_EVIDENCE, SURFACE
    from .host_security_contract import HOST_SECURITY

    return {
        **SCHEMA, "title": "MoCuSysDataCollector status and inventory report v3",
        "properties": {**SCHEMA["properties"], "schema_version": enum(3), "inventory": INVENTORY,
                       "monitoring": MONITORING, "delivery": DELIVERY,
                       "surface": SURFACE, "software_builds": BUILDS, "running_images": IMAGE_EVIDENCE,
                       "host_security": HOST_SECURITY,
                       "disk_measurement_scope": enum("collector_namespace", "unknown")},
        "required": [*SCHEMA["required"], "inventory"],
    }


def report_limit(version, kind=None):
    if version == 3 and kind == "operations":
        from .report_delivery import MAX_OPERATIONS_REPORT
        return MAX_OPERATIONS_REPORT
    if version == 3:
        from .inventory_contract import MAX_INVENTORY_REPORT
        return MAX_INVENTORY_REPORT
    return MAX_REPORT


def validate_report(report, raw_size=None):
    if not isinstance(report, dict):
        raise ValueError("report_shape")
    version = report.get("schema_version")
    validate(report, report_schema(version))
    from .report_delivery import kind, validate_delivery
    limit = report_limit(version, kind(report))
    if (raw_size is not None and raw_size > limit) or len(encode(report)) > limit:
        raise ValueError("report_budget")
    validate_delivery(report)
    if any(report[key] != report["legacy"][key] for key in ("host_id", "report_id", "collected_at", "environment")):
        raise ValueError("report_binding")
    for group in report["modules"].values():
        aliases = [row["alias"] for row in group["records"]]
        if len(set(aliases)) != len(aliases):
            raise ValueError("duplicate_alias")
    if version == 3:
        if host_security := report.get("host_security"):
            observed = host_security["observed_at"]
            if observed and not timedelta(minutes=-5) <= timestamp(report["collected_at"]) - timestamp(observed) <= timedelta(minutes=20):
                raise ValueError("host_security_clock")
            if host_security["status"] in ("ok", "partial") and observed is None:
                raise ValueError("host_security_missing_observation")
            if host_security.get("kernel_build_verified") and (
                not host_security["running_kernel_source"] or not host_security["running_kernel_release"]
                or report["legacy"]["kernel"]["running"] not in (None, host_security["running_kernel_release"])
            ):
                raise ValueError("host_security_kernel_binding")
            if host_security.get("kernel_build_verified") is False and host_security["running_kernel_source"] is not None:
                raise ValueError("host_security_unverified_kernel")
            for name in ("services", "local_certificates"):
                if len({row["alias"] for row in host_security[name]}) != len(host_security[name]):
                    raise ValueError("host_security_duplicate_alias")
        if "surface" in report:
            from .surface_contract import check_surface

            check_surface(report["surface"], projected=True)
        if "monitoring" in report:
            monitoring = report["monitoring"]
            collected = timestamp(report["collected_at"])
            observed = [monitoring["system"]] if monitoring["system"] is not None else []
            for name in ("services", "timers", "mounts", "host_mounts", "interfaces"):
                if len({row["alias"] for row in monitoring.get(name, [])}) != len(monitoring.get(name, [])):
                    raise ValueError("monitoring_duplicate")
                if name == "host_mounts":
                    for row in monitoring.get(name, []):
                        if row.get("measurement_scope") != "host":
                            raise ValueError("mount_scope")
                        taken = timestamp(row["observed_at"])
                        if not collected - timedelta(minutes=30) <= taken <= collected + timedelta(minutes=5):
                            raise ValueError("host_mount_timestamp")
                else:
                    observed.extend(monitoring.get(name, []))
            for row in observed:
                taken = timestamp(row["observed_at"])
                if abs(taken - collected) > timedelta(minutes=5) or any(
                    timestamp(value) > taken + timedelta(minutes=5) for key, value in row.items()
                    if value is not None and (key.endswith("_at") or key == "active_since") and key != "next_trigger_at"
                ):
                    raise ValueError("monitoring_timestamp")
            if "cron" in monitoring:
                from .cron import validate_schedules

                cron = monitoring["cron"]
                if len({row["alias"] for row in cron}) != len(cron):
                    raise ValueError("cron_duplicate")
                for row in cron:
                    validate_schedules(row)
                    at = row["observed_at"]
                    partial = bool(row["omitted"] or row["unsupported"])
                    if row["status"] in ("error", "not_available"):
                        if at is not None or partial or row["schedules"]:
                            raise ValueError("cron_status")
                    elif at is None or timestamp(at) > collected + timedelta(minutes=5) or (
                        row["status"] != "stale" and (row["status"] == "partial") != partial
                    ):
                        raise ValueError("cron_status")
            candidates = monitoring["apt"]["candidates"]
            if len({(row["package"], row["arch"]) for row in candidates}) != len(candidates):
                raise ValueError("candidate_duplicate")
        packages = report["inventory"]["packages"]
        rows = packages["entries"]
        if packages["count"] != len(rows) or len({(row["package"], row["arch"]) for row in rows}) != len(rows):
            raise ValueError("package_inventory_count")
        coverage = packages.get("coverage")
        if coverage is not None:
            installed, suppressed = coverage["installed"], coverage["suppressed"]
            status = packages["status"]
            valid_counts = (
                installed is None and suppressed is None and not rows and status == "not_available"
                or installed is not None and suppressed is not None and installed == len(rows) + suppressed
                and status == ("partial" if suppressed else "ok")
            )
            if not valid_counts or packages["observed_at"] is None or any(not public_package(row) for row in rows):
                raise ValueError("package_inventory_policy")
        elif packages["status"] not in ("ok", "not_configured") or (
            packages["status"] == "ok" and packages["observed_at"] is None
            or packages["status"] == "not_configured" and (rows or packages["observed_at"] is not None)
        ):
            raise ValueError("package_inventory_status")
        docker = report["inventory"]["docker"]
        if "delivery" in report and any(not public_package(row) for row in docker["installed_components"]):
            raise ValueError("docker_inventory_policy")
        snapshot = docker["snapshot"]
        if snapshot is not None:
            from .inventory_contract import check_docker_discovery

            check_docker_discovery(snapshot)
            containers = snapshot["containers"]
            if len({item["alias"] for item in containers}) != len(containers):
                raise ValueError("container_inventory_alias")
            for container in containers:
                mounts = container["mounts"]
                aliases = {mount["alias"] for mount in mounts}
                if len(aliases) != len(mounts) or any(
                    mount["parent_alias"] is not None and mount["parent_alias"] not in aliases for mount in mounts
                ):
                    raise ValueError("mount_inventory_alias")


def public_package(row):
    origin = row.get("public_origin")
    return bool(row.get("source_package") and row.get("source_version") and (
        origin == "debian" and row.get("archive_source_match") is True and row.get("archive_suites")
        or origin == "nodesource" and row["package"] == row["source_package"] == "nodejs"
        and row.get("archive_source_match") is False and "archive_suites" not in row
    ))
