"""Authenticated ingestion and deterministic, read-only fleet recommendations."""
import os
import sqlite3
import stat
import subprocess
import sys
from contextlib import closing, contextmanager
from datetime import timedelta
from pathlib import Path

from . import debian_advisories
from .contracts import ALIAS, EMAIL, SafeParser, decode, encode, fields, matches, now, path_value, timestamp
from .fleet_contract import validate_report
from .fleet_transport import MAX_MIME, fingerprint, private_config, unpack
from .mail import state_directory

MAX_HOSTS = 128
MAX_FINDINGS = 512
MAX_REPORTS_PER_HOST = 512
REPLAY_AGE = timedelta(hours=72)
FUTURE = timedelta(minutes=5)
UNKNOWN = {"not_available", "unsupported", "stale", "partial", "truncated", "error"}
DEFAULT_LIMITS = {"disk_used_bp": 9000, "disk_growth_days": 30, "certificate_days": 14, "support_days": 180}
LIMIT_RANGES = {"disk_used_bp": (1, 10000), "disk_growth_days": (1, 365),
                "certificate_days": (1, 90), "support_days": (1, 365)}


def config_for(config):
    if not isinstance(config, dict):
        raise ValueError("config_type")
    config = {"advisory_file": None, **config}
    fields(config, ("recipient", "gpg_home", "retention_days", "hosts", "advisory_file"))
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
        host = {"limits": {}, **host}
        fields(host, ("sender", "signer", "environment", "expected_interval_seconds", "backup_max_age_seconds", "limits"))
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
        hosts[alias] = {**host, "limits": {**DEFAULT_LIMITS, **limits}}
        signers.add(host["signer"])
    return config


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
        yield db


def cutoff(instant, duration):
    return (instant - duration).strftime("%Y-%m-%dT%H:%M:%SZ")


def expire(db, instant, days):
    db.execute("DELETE FROM reports WHERE at < ?", (cutoff(instant, timedelta(days=days)),))


def store(db, report, config, instant):
    validate_report(report)
    host = config["hosts"].get(report["host_id"])
    observed = timestamp(report["collected_at"])
    if host is None or host["environment"] != report["environment"] or not (
        instant - min(REPLAY_AGE, timedelta(days=config["retention_days"])) <= observed <= instant + FUTURE
    ):
        raise ValueError("report_stale_future_or_unknown")
    db.execute("BEGIN IMMEDIATE")
    expire(db, instant, config["retention_days"])
    cursor = db.execute("INSERT OR IGNORE INTO reports VALUES (?, ?, ?, ?)",
                        (report["host_id"], report["report_id"], report["collected_at"], encode(report)))
    inserted = cursor.rowcount == 1
    db.execute("""DELETE FROM reports WHERE host = ? AND report_id IN (
        SELECT report_id FROM reports WHERE host = ? ORDER BY at DESC LIMIT -1 OFFSET ?
    )""", (report["host_id"], report["host_id"], MAX_REPORTS_PER_HOST))
    db.commit()
    return inserted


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


def findings(report, earlier, host, policy, instant, advisories=None):
    result = []
    collected = timestamp(report["collected_at"])
    limits = policy.get("limits", DEFAULT_LIMITS)
    delayed = (instant - collected).total_seconds() > policy["expected_interval_seconds"]

    def add(code, module, alias, evidence, *, uncertain=False, window=None):
        severity, recommendation, benefit = ACTIONS[code]
        result.append({
            "code": code, "severity": severity, "host_id": host, "module": module, "alias": alias,
            "evidence": evidence, "observed_at": report["collected_at"], "window_seconds": window,
            "uncertainty": "partial_or_projected" if uncertain or delayed else "observed",
            "recommendation": recommendation, "benefit": benefit,
            "risk": "Changes can affect availability or recovery.",
            "approval": "operator_approval_required_for_changes",
        })

    if delayed:
        add("report_missing", "delivery", host, {"last_received_report_at": report["collected_at"]}, uncertain=True)

    def prior(module, alias):
        for old in earlier:
            interval = (collected - timestamp(old["collected_at"])).total_seconds()
            if interval < 3600:
                continue
            for row in old["modules"][module]["records"]:
                if row["alias"] == alias and row["status"] == "ok":
                    return row["values"], int(interval)
        return {}, None

    for module, group in report["modules"].items():
        if group["status"] in UNKNOWN or group["omitted"]:
            add("unknown", module, module.replace("_", "-"), {"status": group["status"], "omitted": group["omitted"]},
                uncertain=True)
        for row in group["records"]:
            if row["status"] not in ("ok", "partial"):
                continue
            values, alias = row["values"], row["alias"]
            expected = row["expected"]
            previous, interval = prior(module, alias)
            if module == "disk":
                total, available = values["total_bytes"], values["available_bytes"]
                if total and available is not None:
                    if (total - available) * 10000 >= total * limits["disk_used_bp"]:
                        add("filesystem_pressure", module, alias, {"available_bytes": available, "total_bytes": total})
                    prior_free = previous.get("available_bytes")
                    if interval and interval >= 21600 and previous.get("total_bytes") == total and (
                        prior_free is not None and prior_free > available
                    ):
                        remaining_seconds = available * interval // (prior_free - available)
                        if remaining_seconds <= limits["disk_growth_days"] * 86400:
                            add("filesystem_growth", module, alias, {"remaining_seconds": remaining_seconds,
                                "available_bytes": available, "previous_available_bytes": prior_free},
                                uncertain=True, window=interval)
            elif module in ("system", "services", "events", "docker_containers"):
                if values.get("active_state") == "failed":
                    add("service_failed", module, alias, {"exit_status": values["exit_status"]})
                if expected.get("active_state") and values.get("active_state") not in (None, expected["active_state"]):
                    add("service_state_mismatch", module, alias,
                        {"expected": expected["active_state"], "observed": values["active_state"]})
                previous_schedule = previous.get("next_trigger_at")
                if values.get("active_state") == "active" and previous_schedule and (
                    timestamp(previous_schedule) + timedelta(minutes=5) < collected
                    and values.get("last_trigger_at") is not None
                    and timestamp(values["last_trigger_at"]) < timestamp(previous_schedule)
                ):
                    add("timer_overdue", module, alias, {"scheduled_at": previous_schedule,
                        "last_trigger_at": values["last_trigger_at"]}, uncertain=True, window=interval)
                if values.get("health") == "unhealthy" or values.get("runtime") == "dead":
                    add("docker_unhealthy", module, alias, {"health": values["health"], "runtime": values["runtime"]})
                uptime, old_uptime = values.get("uptime_seconds"), previous.get("uptime_seconds")
                if uptime is not None and old_uptime is not None and interval and uptime + 300 < old_uptime + interval:
                    add("restart_observed", module, alias, {"uptime_seconds": uptime}, uncertain=True, window=interval)
                for key, code in (("restart_count", "restarts_increased"), ("oom_kills", "oom_observed")):
                    measured, last = values.get(key), previous.get(key)
                    if measured is not None and last is not None and measured > last:
                        add(code, module, alias, {"delta": measured - last}, window=interval)
                if values.get("oom_killed") is True:
                    add("oom_observed", module, alias, {"oom_killed": True})
                if module == "events":
                    events = {key: value for key, value in values.items() if isinstance(value, int) and value > 0}
                    if events:
                        add("events_observed", module, alias, events, window=row["window_seconds"])
            elif module == "backups":
                if values["outcome"] == "failure":
                    add("backup_failed", module, alias, {"outcome": "failure"}, window=row["window_seconds"])
                if values["integrity"] == "failure":
                    add("backup_integrity_failed", module, alias, {"integrity": "failure"}, window=row["window_seconds"])
                last = values["last_success_at"]
                if last is None:
                    add("unknown", module, alias, {"last_success_at": None}, uncertain=True)
                elif (instant - timestamp(last)).total_seconds() > (
                    expected["interval_seconds"] or policy["backup_max_age_seconds"]
                ):
                    add("backup_overdue", module, alias, {"last_success_at": last})
            elif module == "ports" and values["docker_published"] is True:
                firewall = report["modules"]["hardening"]["records"]
                if not any(row["alias"] == alias and row["status"] == "ok" and
                           row["values"]["docker_forward_filter_verified"] is True for row in firewall):
                    add("docker_port_unverified", module, alias, {"port": values["port"], "binding": values["binding"]},
                        uncertain=True)
            elif module == "network_checks" and (values["dns_ok"] is False or values["reachable"] is False):
                add("network_unreachable", module, alias, {"dns_ok": values["dns_ok"], "reachable": values["reachable"]},
                    window=row["window_seconds"])
            elif module == "hardware" and (values["health"] == "failed" or values["raid_degraded"] is True):
                add("hardware_degraded", module, alias, {"health": values["health"], "raid_degraded": values["raid_degraded"]})
            elif module == "certificates" and values["expires_at"]:
                if timestamp(values["expires_at"]) - instant <= timedelta(days=limits["certificate_days"]):
                    add("certificate_expiry", module, alias, {"expires_at": values["expires_at"]})
            elif module == "debian_support" and values["support_until"]:
                if timestamp(values["support_until"]) - instant <= timedelta(days=limits["support_days"]):
                    add("support_deadline", module, alias, {"support_until": values["support_until"]})
            elif module == "applications" and (values["healthy"] is False or values["replication_ok"] is False):
                add("application_unhealthy", module, alias,
                    {"healthy": values["healthy"], "replication_ok": values["replication_ok"]})
            elif module == "docker_images" and values["fixable_critical"] and values["scanned_at"] and (
                timedelta(0) <= instant - timestamp(values["scanned_at"]) <= timedelta(hours=36)
            ):
                add("image_findings", module, alias, {"fixable_critical": values["fixable_critical"],
                    "scanned_at": values["scanned_at"], "coverage_bp": values["scan_coverage_bp"]},
                    uncertain=values["scan_coverage_bp"] != 10000)
            elif module in ("docker_storage", "storage_categories") and (
                module == "storage_categories" or values["referenced"] is False
            ) and all(values[key] is True for key in (
                "owner_approved_candidate", "backup_verified", "retention_met",
            )):
                add("cleanup_review", module, alias, {"owner_approved_candidate": True})
            if module in ("hardening", "docker_engine", "docker_containers", "ports"):
                drift = {key: {"expected": value, "observed": values[key]} for key, value in expected.items()
                         if value is not None and values[key] is not None and value != values[key]}
                if drift:
                    add("settings_drift", module, alias, drift)

    if report["legacy"]["reboot"]["marker_present"] is True:
        add("restart_pending", "reboot", host, {"marker_present": True})
    elif any(row["status"] == "ok" and row["values"]["restart_pending"] is True
             for row in report["modules"]["debian_support"]["records"]):
        add("restart_pending", "debian_support", host, {"restart_pending": True})
    apt = report["legacy"]["apt"]
    indexes = report["modules"]["apt_indexes"]
    updated = timestamp(apt["index_updated_at"]) if apt["index_updated_at"] is not None else None
    if apt["status"] == "ok" and indexes["status"] == "ok" and any(
        row["status"] == "ok" and row["values"]["security"] is True
        and row["values"]["clock_synchronized"] is True and row["values"]["valid_until"] is not None
        and timestamp(row["values"]["valid_until"]) > instant for row in indexes["records"]
    ) and updated is not None and (
        timedelta(0) <= instant - updated < timedelta(hours=48)
    ):
        import apt_pkg
        apt_pkg.init_system()
        for row in apt["packages"]:
            installed = row["installed"]
            if installed:
                newer = [version for version in row["security_versions"] if apt_pkg.version_compare(version, installed) > 0]
                if newer:
                    add("security_update", "apt", "packages",
                        {"package": row["package"], "installed": installed, "security_versions": newer,
                         "hold": row["hold"]}, uncertain=apt["truncated"])
    elif apt["status"] != "not_configured":
        add("unknown", "apt", "packages", {"index_status": indexes["status"]}, uncertain=True)
    if advisories is not None:
        for match in debian_advisories.affected(report, advisories):
            add("advisory_match", "apt", "packages", match, uncertain=apt["status"] != "ok")
    return result


def assess(db, config, instant):
    expire(db, instant, config["retention_days"])
    db.commit()
    results = []
    advisories = None
    advisory_file = config.get("advisory_file")
    if advisory_file:
        try:
            advisories = debian_advisories.load(advisory_file, instant)
        except (OSError, ValueError, RecursionError):
            print("advisory_source_unavailable", file=sys.stderr)
    for host, profile in sorted(config["hosts"].items()):
        past = [decode(row[0]) for row in db.execute(
            "SELECT json FROM reports WHERE host=? AND at<=? ORDER BY at DESC, report_id DESC LIMIT 16",
            (host, instant.strftime("%Y-%m-%dT%H:%M:%SZ")),
        )]
        if past:
            results.extend(findings(past[0], past[1:], host, profile, instant, advisories))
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
            "advisory_status": "not_configured" if not advisory_file else "ok" if advisories is not None else "not_available",
            "findings": results[:MAX_FINDINGS], "omitted": max(0, len(results) - MAX_FINDINGS)}


def main():
    parser = SafeParser(prog="mocu-fleet-receiver")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("action", choices=("ingest", "assess"))
    args = parser.parse_args()
    try:
        config = config_for(private_config(args.config))
        instant = timestamp(now())
        if args.action == "ingest":
            raw = sys.stdin.buffer.read(MAX_MIME + 1)
            report = unpack(raw, config["gpg_home"], config["recipient"], config["hosts"])
            with database(args.state) as db:
                inserted = store(db, report, config, instant)
            print("report_received" if inserted else "report_duplicate")
        else:
            with database(args.state) as db:
                sys.stdout.buffer.write(encode(assess(db, config, instant)) + b"\n")
        return 0
    except (OSError, ValueError, RecursionError, ImportError, sqlite3.Error, subprocess.SubprocessError):
        print("receiver_operation_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
