"""Authenticated ingestion and deterministic, read-only fleet recommendations."""
import os
import sqlite3
import stat
import subprocess
import sys
from contextlib import closing, contextmanager
from datetime import timedelta
from pathlib import Path

from . import debian_advisories, debian_tracker
from .contracts import ALIAS, EMAIL, SafeParser, decode, encode, fields, matches, now, path_value, timestamp
from .debian_apt import archive_freshness
from .debian_versions import backend as version_backend, compare as version_compare
from .fleet_contract import MAX_EXPORT_AGE, missing_expected_fields, validate_report
from .fleet_transport import MAX_INVENTORY_MIME, fingerprint, private_config, unpack
from .report_delivery import SNAPSHOT_AGE, kind
from .mail import state_directory

MAX_HOSTS = 128
MAX_FINDINGS = 512
MAX_REPORTS_PER_HOST = 512
MAX_REPORT_BYTES_PER_HOST = 16 * 1024 * 1024
MAX_REPLAY_IDS_PER_HOST = 8192
REPLAY_AGE = timedelta(hours=72)
FUTURE = timedelta(minutes=5)
IMAGE_SCAN_MAX_AGE = timedelta(hours=36)
UNKNOWN = {"not_available", "unsupported", "stale", "partial", "truncated", "error"}
DEFAULT_LIMITS = {"disk_used_bp": 9000, "disk_growth_days": 30, "certificate_days": 14, "support_days": 180}
LIMIT_RANGES = {"disk_used_bp": (1, 10000), "disk_growth_days": (1, 365),
                "certificate_days": (1, 90), "support_days": (1, 365)}


def config_for(config):
    if not isinstance(config, dict):
        raise ValueError("config_type")
    config = {"advisory_file": None, "notify_sandbox": False, **config}
    fields(config, ("recipient", "gpg_home", "retention_days", "hosts", "advisory_file", "notify_sandbox"))
    if type(config["notify_sandbox"]) is not bool:
        raise ValueError("sandbox_notification")
    if not matches(config["recipient"], EMAIL):
        raise ValueError("address")
    path_value(config["gpg_home"])
    if config["advisory_file"] is not None:
        path_value(config["advisory_file"])
    if type(config["retention_days"]) is not int or not 1 <= config["retention_days"] <= 365:
        raise ValueError("retention")
    hosts = config["hosts"]
    if not isinstance(hosts, dict) or not 1 <= len(hosts) <= MAX_HOSTS:
        raise ValueError("host_limit")
    signers = set()
    for alias, host in hosts.items():
        if not isinstance(host, dict):
            raise ValueError("host_config")
        host = {"limits": {}, "monitoring": None, "require_split": False, **host}
        fields(host, ("sender", "signer", "environment", "expected_interval_seconds", "backup_max_age_seconds", "limits",
                      "monitoring", "require_split"))
        if type(host["require_split"]) is not bool:
            raise ValueError("receiver_split_policy")
        if not matches(alias, ALIAS) or not matches(host["sender"], EMAIL) or not fingerprint(host["signer"]) or (
            host["signer"] in signers or host["environment"] not in ("sandbox", "production")
        ):
            raise ValueError("host_identity")
        for key in ("expected_interval_seconds", "backup_max_age_seconds"):
            if type(host[key]) is not int or not 900 <= host[key] <= 2592000:
                raise ValueError("host_interval")
        limits = host["limits"]
        if not isinstance(limits, dict) or set(limits) - DEFAULT_LIMITS.keys():
            raise ValueError("host_threshold")
        for key, value in limits.items():
            lower, upper = LIMIT_RANGES[key]
            if type(value) is not int or not lower <= value <= upper:
                raise ValueError("host_threshold")
        if host["monitoring"] is not None:
            from .monitor_assessment import host_policy
            host["monitoring"] = host_policy(host["monitoring"])
        hosts[alias] = {**host, "limits": {**DEFAULT_LIMITS, **limits}}
        signers.add(host["signer"])
    environment_for(config)
    return config


def environment_for(config):
    environments = {host["environment"] for host in config["hosts"].values()}
    if len(environments) != 1 or environments - {"sandbox", "production"}:
        raise ValueError("mixed_receiver_environment")
    return next(iter(environments))


def bind_environment(db, config):
    environment = environment_for(config)
    existing = db.execute("SELECT value FROM receiver_state WHERE key='environment'").fetchone()
    if existing is None:
        history = db.execute("SELECT DISTINCT json_extract(CAST(json AS TEXT),'$.environment') FROM reports")
        if any(row[0] != environment for row in history):
            raise ValueError("receiver_environment_history")
        db.execute("INSERT OR IGNORE INTO receiver_state VALUES ('environment',?)", (environment,))
        existing = db.execute("SELECT value FROM receiver_state WHERE key='environment'").fetchone()
    if existing != (environment,):
        raise ValueError("receiver_environment")
    return environment


@contextmanager
def database(directory):
    state_directory(directory)
    path = directory / "history.sqlite"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb+") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("database_permissions")
    with closing(sqlite3.connect(path, timeout=3)) as db, db:
        db.execute("PRAGMA secure_delete=ON")
        db.execute("PRAGMA max_page_count=32768")
        db.execute("""CREATE TABLE IF NOT EXISTS reports (
            host TEXT NOT NULL, report_id TEXT NOT NULL, at TEXT NOT NULL, json BLOB NOT NULL,
            PRIMARY KEY (host, report_id)
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS report_timeline ON reports(host, at DESC)")
        db.execute("""CREATE TABLE IF NOT EXISTS inventory_snapshots (
            host TEXT NOT NULL, report_id TEXT NOT NULL, at TEXT NOT NULL, json BLOB NOT NULL,
            PRIMARY KEY (host, report_id)
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS snapshot_timeline ON inventory_snapshots(host, at DESC)")
        db.execute("CREATE TABLE IF NOT EXISTS receiver_state (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS host_delivery (host TEXT PRIMARY KEY, at TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS incidents (id TEXT PRIMARY KEY, details BLOB NOT NULL)")
        db.execute("""CREATE TABLE IF NOT EXISTS report_replay (
            host TEXT NOT NULL, report_id TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY(host,report_id)
        )""")
        db.execute("CREATE INDEX IF NOT EXISTS replay_expiration ON report_replay(at)")
        yield db


def cutoff(instant, duration):
    return (instant - duration).strftime("%Y-%m-%dT%H:%M:%SZ")


def expire(db, instant, days):
    db.execute("DELETE FROM reports WHERE at < ?", (cutoff(instant, timedelta(days=days)),))
    db.execute("DELETE FROM inventory_snapshots WHERE at < ?", (cutoff(instant, min(timedelta(days=days), SNAPSHOT_AGE)),))


def store(db, report, config, instant):
    validate_report(report)
    host = config["hosts"].get(report["host_id"])
    observed = timestamp(report["collected_at"])
    if host is None or host["environment"] != report["environment"] or not (
        instant - min(REPLAY_AGE, timedelta(days=config["retention_days"])) <= observed <= instant + FUTURE
    ):
        raise ValueError("report_stale_future_or_unknown")
    if host.get("require_split") and kind(report) == "combined":
        raise ValueError("receiver_split_required")
    inventory = kind(report) == "inventory"
    table = "inventory_snapshots" if inventory else "reports"
    with db:
        db.execute("BEGIN IMMEDIATE")
        bind_environment(db, config)
        expire(db, instant, config["retention_days"])
        db.execute("DELETE FROM report_replay WHERE at < ?", (cutoff(instant, REPLAY_AGE),))
        identity = (report["host_id"], report["report_id"], report["collected_at"])
        seen = db.execute("INSERT OR IGNORE INTO report_replay VALUES (?, ?, ?)", identity)
        inserted = False
        if seen.rowcount == 1:
            count, = db.execute("SELECT COUNT(*) FROM report_replay WHERE host=?", (report["host_id"],)).fetchone()
            if count > MAX_REPLAY_IDS_PER_HOST:
                raise ValueError("replay_storage_limit")
            cursor = db.execute(f"INSERT OR IGNORE INTO {table} VALUES (?, ?, ?, ?)", (*identity, encode(report)))
            inserted = cursor.rowcount == 1
        if not inventory and (inserted or kind(report) == "combined"):
            db.execute("""INSERT INTO host_delivery VALUES (?,?) ON CONFLICT(host) DO UPDATE SET at=MAX(at,excluded.at)""",
                       (report["host_id"], instant.strftime("%Y-%m-%dT%H:%M:%SZ")))
        split = kind(report) != "combined" or db.execute(
            "SELECT 1 FROM inventory_snapshots WHERE host=? LIMIT 1", (report["host_id"],)
        ).fetchone() is not None
        retain_host(db, "reports", report["host_id"], split)
        if inventory:
            retain_host(db, "inventory_snapshots", report["host_id"], True)
    return inserted


def retain_host(db, table, host, split):
    budget = MAX_REPORT_BYTES_PER_HOST // 2 if split else MAX_REPORT_BYTES_PER_HOST
    rows = MAX_REPORTS_PER_HOST // 2 if split else MAX_REPORTS_PER_HOST
    db.execute(f"""DELETE FROM {table} WHERE host = ? AND report_id IN (
        SELECT report_id FROM (
            SELECT report_id, ROW_NUMBER() OVER timeline AS position, SUM(length(json)) OVER timeline AS bytes
            FROM {table} WHERE host = ? WINDOW timeline AS (ORDER BY at DESC, report_id DESC)
        ) WHERE position > ? OR bytes > ?
    )""", (host, host, rows, budget))


ACTIONS = {
    "report_missing": ("high", "Check collector schedule, route and recipient delivery.", "Restores fleet visibility."),
    "unknown": ("info", "Verify source rights, clocks or data coverage.", "Restores evidence for assessment."),
    "filesystem_pressure": ("high", "Review capacity and approved retention options.", "Reduces risk of write failure."),
    "filesystem_growth": ("medium", "Review growth and schedule capacity work.", "Allows expansion before exhaustion."),
    "service_failed": ("high", "Review the permitted service diagnostics.", "Identifies the reason for service loss."),
    "service_state_mismatch": ("medium", "Compare effective service state with the configured target.", "Finds drift."),
    "timer_overdue": ("medium", "Verify whether the expected timer triggered.", "Identifies a missed schedule."),
    "network_unreachable": ("medium", "Check the approved target and local network path.", "Identifies connectivity loss."),
    "restart_observed": ("info", "Check whether this restart was planned.", "Clarifies the cause of the restart."),
    "restarts_increased": ("medium", "Investigate the service restart trend.", "Finds repeated failure."),
    "oom_observed": ("high", "Check memory demand and permitted resource limits.", "Reduces risk of further job loss."),
    "events_observed": ("medium", "Review the allowed event source for the affected time window.", "Finds recurring errors."),
    "backup_failed": ("high", "Inspect the backup job and validate a recovery point.", "Restores backup coverage."),
    "backup_integrity_failed": ("high", "Validate a separate recovery point and inspect integrity checks.", "Reduces recovery risk."),
    "backup_overdue": ("high", "Check the job schedule and most recent successful backup.", "Identifies recovery gaps."),
    "security_update": ("high", "Review the applicable Debian advisory and plan the update.", "Reduces exposure."),
    "advisory_match": ("high", "Review the distribution-specific Debian advisory and fix version.", "Reduces exposure."),
    "support_deadline": ("medium", "Plan an upgrade with continued Debian support.", "Maintains update coverage."),
    "restart_pending": ("medium", "Confirm the restart reason and arrange a maintenance window.", "Allows pending changes to take effect."),
    "application_unhealthy": ("high", "Review the approved application health indicators.", "Helps restore the service."),
    "docker_unhealthy": ("high", "Check the affected container and its dependencies.", "Identifies service impact."),
    "docker_port_unverified": ("medium", "Verify Docker forwarding policy for the published port.", "Confirms protection."),
    "hardware_degraded": ("high", "Verify hardware health and backup availability.", "Protects against data loss."),
    "certificate_expiry": ("high", "Verify the renewal schedule and trust chain.", "Reduces risk of service outage."),
    "settings_drift": ("medium", "Review measured values against the approved configuration.", "Finds policy drift."),
    "image_findings": ("high", "Review current image advisories and available rebuilds.", "Reduces image-related exposure."),
    "cleanup_review": ("info", "Review the owner's removal authorization before any action.", "Identifies capacity options."),
}


def expired_export(row, instant):
    observed_at = row["observed_at"]
    return row["source"] == "export" and observed_at is not None and (
        instant - timestamp(observed_at)
    ).total_seconds() >= MAX_EXPORT_AGE


def findings(report, earlier, host, policy, instant, advisories=None):
    result = []
    collected = timestamp(report["collected_at"])
    limits = policy.get("limits", DEFAULT_LIMITS)
    delayed = (instant - collected).total_seconds() > policy["expected_interval_seconds"]

    def add(code, module, alias, evidence, *, uncertain=False, window=None, row=None, observed_at=None,
            severity=None):
        default_severity, recommendation, benefit = ACTIONS[code]
        if observed_at is None:
            observed_at = report["collected_at"] if row is None else row["observed_at"]
        if row is not None:
            if window is None:
                window = row["window_seconds"]
            uncertain = uncertain or row["status"] != "ok" or expired_export(row, instant)
        result.append({
            "code": code, "severity": severity or default_severity, "host_id": host, "module": module, "alias": alias,
            "evidence": evidence, "observed_at": observed_at, "window_seconds": window,
            "uncertainty": "partial_or_projected" if uncertain or delayed else "observed",
            "recommendation": recommendation, "benefit": benefit,
            "risk": "Changes can affect availability or recovery.",
            "approval": "operator_approval_required_for_changes",
        })

    if delayed:
        add("report_missing", "delivery", host, {"last_received_report_at": report["collected_at"]}, uncertain=True)

    def prior(module, current_row):
        if current_row["observed_at"] is None or current_row["status"] == "stale" or expired_export(current_row, instant):
            return {}, None
        observed = timestamp(current_row["observed_at"])
        latest = None
        for old in earlier:
            for row in old["modules"][module]["records"]:
                if (row["alias"] != current_row["alias"] or row["source"] != current_row["source"]
                        or row["status"] != "ok" or row["observed_at"] is None):
                    continue
                earlier_time = timestamp(row["observed_at"])
                if observed - earlier_time >= timedelta(hours=1) and (latest is None or earlier_time > latest[0]):
                    latest = earlier_time, row["values"]
        return ({}, None) if latest is None else (latest[1], int((observed - latest[0]).total_seconds()))

    for module, group in report["modules"].items():
        if group["status"] in UNKNOWN or group["omitted"]:
            add("unknown", module, module.replace("_", "-"), {"status": group["status"], "omitted": group["omitted"]},
                uncertain=True)
        for row in group["records"]:
            values, alias = row["values"], row["alias"]
            expected = row["expected"]

            def add_row(code, evidence, *, uncertain=False, window=None):
                add(code, module, alias, evidence, uncertain=uncertain, window=window, row=row)

            missing = missing_expected_fields(values, expected)
            if missing:
                add_row("unknown", {"missing_fields": missing}, uncertain=True)
            if row["status"] not in ("ok", "partial", "stale"):
                continue
            stale = row["status"] == "stale" or expired_export(row, instant)
            if stale:
                add_row("unknown", {"status": "stale", "source": row["source"]}, uncertain=True)
            previous, interval = prior(module, row)
            if module == "disk":
                if kind(report) == "operations":
                    # The pilot uses its independently scoped host mount records.
                    continue
                total, available = values["total_bytes"], values["available_bytes"]
                if total and available is not None:
                    if (total - available) * 10000 >= total * limits["disk_used_bp"]:
                        add_row("filesystem_pressure", {"available_bytes": available, "total_bytes": total})
                    prior_free = previous.get("available_bytes")
                    if interval and interval >= 21600 and previous.get("total_bytes") == total and (
                        prior_free is not None and prior_free > available
                    ):
                        remaining_seconds = available * interval // (prior_free - available)
                        if remaining_seconds <= limits["disk_growth_days"] * 86400:
                            add_row("filesystem_growth", {"remaining_seconds": remaining_seconds,
                                "available_bytes": available, "previous_available_bytes": prior_free},
                                uncertain=True, window=interval)
            elif module in ("system", "services", "events", "docker_containers"):
                if values.get("active_state") == "failed":
                    add_row("service_failed", {"exit_status": values["exit_status"]})
                if expected.get("active_state") and values.get("active_state") not in (None, expected["active_state"]):
                    add_row("service_state_mismatch",
                        {"expected": expected["active_state"], "observed": values["active_state"]})
                previous_schedule = previous.get("next_trigger_at")
                if values.get("active_state") == "active" and previous_schedule and (
                    timestamp(previous_schedule) + timedelta(minutes=5) < timestamp(row["observed_at"])
                    and values.get("last_trigger_at") is not None
                    and timestamp(values["last_trigger_at"]) < timestamp(previous_schedule)
                ):
                    add_row("timer_overdue", {"scheduled_at": previous_schedule,
                        "last_trigger_at": values["last_trigger_at"]}, uncertain=True, window=interval)
                if values.get("health") == "unhealthy" or values.get("runtime") == "dead":
                    add_row("docker_unhealthy", {"health": values["health"], "runtime": values["runtime"]})
                uptime, old_uptime = values.get("uptime_seconds"), previous.get("uptime_seconds")
                if uptime is not None and old_uptime is not None and interval and uptime + 300 < old_uptime + interval:
                    add_row("restart_observed", {"uptime_seconds": uptime}, uncertain=True, window=interval)
                for key, code in (("restart_count", "restarts_increased"), ("oom_kills", "oom_observed")):
                    measured, last = values.get(key), previous.get(key)
                    if measured is not None and last is not None and measured > last:
                        add_row(code, {"delta": measured - last}, window=interval)
                if values.get("oom_killed") is True:
                    add_row("oom_observed", {"oom_killed": True})
                if module == "events":
                    events = {key: value for key, value in values.items() if isinstance(value, int) and value > 0}
                    if events:
                        add_row("events_observed", events, window=row["window_seconds"])
            elif module == "backups":
                if values["outcome"] == "failure":
                    add_row("backup_failed", {"outcome": "failure"}, window=row["window_seconds"])
                if values["integrity"] == "failure":
                    add_row("backup_integrity_failed", {"integrity": "failure"}, window=row["window_seconds"])
                last = values["last_success_at"]
                if last is None:
                    add_row("unknown", {"last_success_at": None}, uncertain=True)
                elif (instant - timestamp(last)).total_seconds() > (
                    expected["interval_seconds"] or policy["backup_max_age_seconds"]
                ):
                    add_row("backup_overdue", {"last_success_at": last})
            elif module == "ports" and values["docker_published"] is True:
                firewall = report["modules"]["hardening"]["records"]
                if not any(proof["alias"] == alias and proof["status"] == "ok" and not expired_export(proof, instant)
                           and proof["values"]["docker_forward_filter_verified"] is True for proof in firewall):
                    add_row("docker_port_unverified", {"port": values["port"], "binding": values["binding"]},
                        uncertain=True)
            elif module == "network_checks" and (values["dns_ok"] is False or values["reachable"] is False):
                add_row("network_unreachable", {"dns_ok": values["dns_ok"], "reachable": values["reachable"]},
                    window=row["window_seconds"])
            elif module == "hardware" and (values["health"] == "failed" or values["raid_degraded"] is True):
                add_row("hardware_degraded", {"health": values["health"], "raid_degraded": values["raid_degraded"]})
            elif module == "certificates" and values["expires_at"]:
                if timestamp(values["expires_at"]) - instant <= timedelta(days=limits["certificate_days"]):
                    add_row("certificate_expiry", {"expires_at": values["expires_at"]})
            elif module == "debian_support" and values["support_until"]:
                if timestamp(values["support_until"]) - instant <= timedelta(days=limits["support_days"]):
                    add_row("support_deadline", {"support_until": values["support_until"]})
            elif module == "applications" and (values["healthy"] is False or values["replication_ok"] is False):
                add_row("application_unhealthy",
                    {"healthy": values["healthy"], "replication_ok": values["replication_ok"]})
            elif module == "docker_images":
                scanned_at = values["scanned_at"]
                coverage = values["scan_coverage_bp"]
                high = values["fixable_high"]
                critical = values["fixable_critical"]
                scan_age = None if scanned_at is None else instant - timestamp(scanned_at)
                gaps = []
                if scan_age is None:
                    gaps.append("scan_time_missing")
                elif scan_age < timedelta(0):
                    gaps.append("scan_time_future")
                elif scan_age >= IMAGE_SCAN_MAX_AGE:
                    gaps.append("scan_expired")
                if coverage is None:
                    gaps.append("scan_coverage_missing")
                elif coverage < 10000:
                    gaps.append("scan_coverage_incomplete")
                if high is None:
                    gaps.append("high_count_missing")
                if critical is None:
                    gaps.append("critical_count_missing")
                evidence = {"scanned_at": scanned_at, "coverage_bp": coverage,
                            "fixable_high": high, "fixable_critical": critical}
                if gaps:
                    add_row("unknown", {**evidence, "scan_issues": gaps}, uncertain=True)
                if (high or critical) and scan_age is not None and scan_age >= timedelta(0):
                    add("image_findings", module, alias, evidence, row=row, observed_at=scanned_at,
                        severity="high" if critical else "medium", uncertain=bool(gaps))
            elif not stale and module in ("docker_storage", "storage_categories") and (
                module == "storage_categories" or values["referenced"] is False
            ) and all(values[key] is True for key in (
                "owner_approved_candidate", "backup_verified", "retention_met",
            )):
                add_row("cleanup_review", {"owner_approved_candidate": True})
            if module in ("hardening", "docker_engine", "docker_containers", "ports"):
                drift = {key: {"expected": value, "observed": values[key]} for key, value in expected.items()
                         if value is not None and values[key] is not None and value != values[key]}
                if drift:
                    add_row("settings_drift", drift)

    if report["legacy"]["reboot"]["marker_present"] is True:
        add("restart_pending", "reboot", host, {"marker_present": True})
    else:
        hint = next((row for row in report["modules"]["debian_support"]["records"]
                     if row["status"] == "ok" and row["values"]["restart_pending"] is True
                     and not expired_export(row, instant)), None)
        if hint is not None:
            add("restart_pending", "debian_support", hint["alias"], {"restart_pending": True}, row=hint)
    apt = report["legacy"]["apt"]
    indexes = report["modules"]["apt_indexes"]
    archives = [row for row in indexes["records"] if row["values"]["security"] is not None]
    updated = timestamp(apt["index_updated_at"]) if apt["index_updated_at"] is not None else None
    archive_states = [(row, *archive_freshness(row["values"], updated, instant)) for row in archives]
    for row, status, issues in archive_states:
        if status != "ok":
            add("unknown", "apt_indexes", row["alias"], {
                "status": status, "issues": list(issues), "date": row["values"]["date"],
                "valid_until": row["values"]["valid_until"],
            }, uncertain=True, row=row)
    indexes_current = (
        apt["status"] == "ok" and indexes["status"] in ("ok", "partial") and not indexes["omitted"]
        and any(row["values"]["security"] is True for row in archives)
        and all(row["status"] == status == "ok" for row, status, _ in archive_states)
    )
    unproven_counts = [row["values"]["unproven_installed_count"] for row in indexes["records"]
                       if row["values"]["unproven_installed_count"] is not None]
    unproven = max(unproven_counts, default=None)
    missing_versions = sum(row["installed"] is None for row in apt["packages"])
    coverage_gaps = apt["truncated"] or missing_versions > 0 or unproven != 0
    if indexes_current and version_backend() is None:
        indexes_current = False
    if indexes_current:
        for row in apt["packages"]:
            installed = row["installed"]
            if installed:
                newer = [version for version in row["security_versions"] if version_compare(version, installed) > 0]
                if newer:
                    add("security_update", "apt", "packages",
                        {"package": row["package"], "installed": installed, "security_versions": newer,
                         "hold": row["hold"]}, uncertain=coverage_gaps)
    if apt["status"] != "not_configured" and (not indexes_current or coverage_gaps):
        add("unknown", "apt", "packages", {
            "index_status": indexes["status"],
            "updated_index_evidence": indexes_current,
            "unproven_installed_count": unproven,
            "rows_without_verified_installed": missing_versions,
            "packages_truncated": apt["truncated"],
        }, uncertain=True)
    if advisories is not None:
        for match in debian_advisories.affected(report, advisories):
            add("advisory_match", "apt", "packages", match, uncertain=(
                not indexes_current or coverage_gaps or match.get("origin_unverified", False)
            ))
    return result


def assess(db, config, instant, *, tracker=None):
    bind_environment(db, config)
    expire(db, instant, config["retention_days"])
    db.commit()
    results = []
    package_assessments = []
    advisories = None
    advisory_file = config.get("advisory_file")
    if advisory_file:
        try:
            advisories = debian_advisories.load(advisory_file, instant)
        except (OSError, ValueError, RecursionError):
            print("advisory_source_unavailable", file=sys.stderr)
    for host, profile in sorted(config["hosts"].items()):
        past = timeline(db, host, instant, profile, 16)
        if past:
            results.extend(findings(past[0], past[1:], host, profile, instant, advisories))
            package_assessments.append({
                "host_id": host, "report_id": past[0]["report_id"], "collected_at": past[0]["collected_at"],
                "analysis": debian_tracker.evaluate(past[0], tracker),
            })
        else:
            severity, recommendation, benefit = ACTIONS["report_missing"]
            results.append({
                "code": "report_missing", "severity": severity, "host_id": host, "module": "delivery",
                "alias": host, "evidence": {"first_report_received": False},
                "observed_at": None, "window_seconds": profile["expected_interval_seconds"],
                "uncertainty": "no_report", "recommendation": recommendation, "benefit": benefit,
                "risk": "Visibility is unavailable.", "approval": "operator_approval_required_for_changes",
            })
    priority = {"high": 0, "medium": 1, "info": 2}
    results.sort(key=lambda result: (priority[result["severity"]], result["host_id"], result["module"], result["alias"]))
    return {"schema_version": 1, "assessed_at": instant.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "debian_tracker_status": "ok" if tracker is not None else "not_available",
            "package_security": package_assessments,
            "advisory_status": "not_configured" if not advisory_file else "ok" if advisories is not None else "not_available",
            "findings": results[:MAX_FINDINGS], "omitted": max(0, len(results) - MAX_FINDINGS)}


def timeline(db, host, instant, settings=None, limit=1):
    return [resolve_snapshot(db, decode(raw), instant) for (raw,) in db.execute(
        """SELECT json FROM reports WHERE host=? AND at<=?
        AND (? = 0 OR json_extract(CAST(json AS TEXT),'$.delivery.kind') = 'operations')
        ORDER BY at DESC, report_id DESC LIMIT ?""",
        (host, instant.strftime("%Y-%m-%dT%H:%M:%SZ"), bool(settings and settings.get("require_split")), limit),
    )]


def resolve_snapshot(db, report, instant):
    if kind(report) != "operations":
        return report
    reference = report["delivery"]
    identifier, at = reference["inventory_id"], reference["inventory_at"]
    status = "not_available" if identifier is None else "stale" if (
        instant - timestamp(at) >= SNAPSHOT_AGE
    ) else "missing"
    if status == "missing":
        found = db.execute("SELECT json FROM inventory_snapshots WHERE host=? AND report_id=? AND at=?",
                           (report["host_id"], identifier, at)).fetchone()
        if found is not None:
            snapshot = decode(found[0])
            if snapshot["environment"] == report["environment"] and snapshot["legacy"]["os"] == report["legacy"]["os"]:
                report["inventory"]["packages"] = snapshot["inventory"]["packages"]
                if "software_builds" in snapshot:
                    report["software_builds"] = snapshot["software_builds"]
                status = "available"
            else:
                status = "mismatch"
    report["inventory_reference_status"] = status
    return report


def latest_report(db, host, instant, settings=None):
    rows = timeline(db, host, instant, settings)
    return rows[0] if rows else {}


def available_tracker(directory, instant):
    try:
        return debian_tracker.load_snapshot(directory, instant)
    except (OSError, ValueError, RecursionError):
        return None


def main():
    parser = SafeParser(prog="mocu-fleet-receiver")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--host")
    parser.add_argument("--offset", type=int)
    parser.add_argument("--route-result", choices=("ok", "error"))
    parser.add_argument("action", choices=("ingest", "assess", "inventory", "refresh-tracker", "package-security",
                                          "monitor", "route-status", "security", "refresh-security-sources"))
    args = parser.parse_args()
    try:
        config = config_for(private_config(args.config))
        instant = timestamp(now())
        if args.offset is not None and (args.action != "package-security" or args.offset < 0):
            raise ValueError("findings_offset")
        if (args.route_result is None) != (args.action != "route-status"):
            raise ValueError("route_result")
        if args.action == "ingest":
            raw = sys.stdin.buffer.read(MAX_INVENTORY_MIME + 1)
            report = unpack(raw, config["gpg_home"], config["recipient"], config["hosts"])
            with database(args.state) as db:
                inserted = store(db, report, config, instant)
            print("report_received" if inserted else "report_duplicate")
        elif args.action == "assess":
            tracker = available_tracker(args.state, instant)
            with database(args.state) as db:
                sys.stdout.buffer.write(encode(assess(db, config, instant, tracker=tracker)) + b"\n")
        elif args.action in ("monitor", "route-status"):
            from .monitor_assessment import monitor, record_route
            with database(args.state) as db:
                if args.action == "route-status":
                    record_route(db, config, instant, args.route_result)
                    print("route_evidence_recorded")
                else:
                    tracker = available_tracker(args.state, instant)
                    sys.stdout.buffer.write(encode(monitor(db, config, instant, tracker)) + b"\n")
        elif args.action in ("security", "refresh-security-sources"):
            from .security_assessment import assess_host, load_public, refresh_public

            with database(args.state) as db:
                bind_environment(db, config)
                expire(db, instant, config["retention_days"])
                reports = {host: latest_report(db, host, instant, settings) for host, settings in config["hosts"].items()
                           if args.host is None or args.host == host}
                if not reports:
                    raise ValueError("host_selector")
            if args.action == "security":
                tracker = available_tracker(args.state, instant)
                public = load_public(args.state, instant)
                result = {"schema_version": 1, "assessed_at": debian_tracker.utc_date(instant),
                          "hosts": [{"host_id": host, **assess_host(report, tracker, public, instant,
                                      config["hosts"][host]["expected_interval_seconds"])}
                                    for host, report in sorted(reports.items())]}
            else:
                result = refresh_public(args.state, reports.values(), instant)
                scope = debian_tracker.scope_for(report for host, report in reports.items() if report and (
                    instant - timestamp(report["collected_at"]) <= timedelta(
                        seconds=config["hosts"][host]["expected_interval_seconds"])
                ))
                try:
                    snapshot = debian_tracker.fetch_snapshot(scope, instant)
                    debian_tracker.save_snapshot(args.state, snapshot)
                    result["debian_tracker"] = "updated"
                except (OSError, ValueError, EOFError, RecursionError, subprocess.SubprocessError):
                    result["debian_tracker"] = "unavailable"
            sys.stdout.buffer.write(encode(result) + b"\n")
        elif args.action == "refresh-tracker":
            from .monitor_assessment import state_put
            with database(args.state) as db:
                bind_environment(db, config)
                scope = debian_tracker.scope_for(
                    report for host in config["hosts"] if (report := latest_report(db, host, instant, config["hosts"][host]))
                    and instant - timestamp(report["collected_at"]) <= timedelta(
                        seconds=config["hosts"][host]["expected_interval_seconds"]
                    )
                )
            try:
                snapshot = debian_tracker.fetch_snapshot(scope, instant)
                debian_tracker.save_snapshot(args.state, snapshot)
            except (OSError, ValueError, EOFError, RecursionError, subprocess.SubprocessError):
                with database(args.state) as db:
                    bind_environment(db, config)
                    state_put(db, "tracker_refresh", {"status": "error", "at": now()})
                raise ValueError("tracker_refresh_failed")
            with database(args.state) as db:
                bind_environment(db, config)
                state_put(db, "tracker_refresh", {"status": "ok", "at": now()})
            print("tracker_updated")
        else:
            if args.host not in config["hosts"]:
                raise ValueError("host_selector")
            with database(args.state) as db:
                bind_environment(db, config)
                expire(db, instant, config["retention_days"])
                report = latest_report(db, args.host, instant, config["hosts"][args.host])
            if "inventory" not in report:
                raise ValueError("inventory_unavailable")
            output = {key: report[key] for key in ("host_id", "report_id", "collected_at")}
            if args.action == "inventory":
                output["inventory"] = report["inventory"]
                if "inventory_reference_status" in report:
                    output["inventory_reference_status"] = report["inventory_reference_status"]
            else:
                tracker = available_tracker(args.state, instant)
                output["analysis"] = debian_tracker.evaluate(report, tracker, offset=args.offset or 0)
            sys.stdout.buffer.write(encode(output) + b"\n")
        return 0
    except (OSError, ValueError, RecursionError, ImportError, sqlite3.Error, subprocess.SubprocessError):
        print("receiver_operation_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
