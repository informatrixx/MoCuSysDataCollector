"""Profile-based monitoring and persisted incident transitions."""
import re
import subprocess
from datetime import timedelta
from functools import cmp_to_key
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from . import debian_tracker
from .contracts import ALIAS, PACKAGE, decode, encode, fields, matches, timestamp
from .debian_advisories import track
from .debian_apt import archive_freshness
from .debian_versions import backend, compare
from .fleet_contract import MAX_EXPORT_AGE
from .monitoring import iso
from .monitoring_contract import MAX_CHECKS

DAY = 86400
SERVICE_MODES = ("required", "oneshot", "maintenance", "socket", "off", "optional")
MAX_INCIDENTS = 8192
MAX_TRANSITIONS = 512
RANK = {"medium": 0, "high": 1}
ACTION = {
    "route_gap": ("Flottenmeldungen fehlen als Beleg.", "Mail-Connector und Verarbeitungslauf prüfen."),
    "tracker_gap": ("Die Debian-Sicherheitsprüfung ist unvollständig.", "Tracker-Abruf und Debian-Vergleich prüfen."),
    "report_missing": ("Aktuelle Hostdaten fehlen.", "Collector-Zeitplan und Zustellung für den Host prüfen."),
    "service_state": ("Ein erwarteter Dienstzustand weicht ab.", "Status der freigegebenen Unit und ihre Abhängigkeit prüfen."),
    "service_restarts": ("Dienstneustarts häufen sich.", "Letzte Dienstfehler und abhängige Komponenten prüfen."),
    "timer_cadence": ("Der erwartete Timerlauf fehlt.", "Timeraktivierung und nächste geplante Auslösung prüfen."),
    "timer_target": ("Der Timerjob weicht vom Profil ab.", "Die zugeordnete Service-Unit prüfen."),
    "timer_failure": ("Der letzte Job ist fehlgeschlagen.", "Den Fehler des Jobs prüfen und seinen letzten Erfolg bestätigen."),
    "timer_long": ("Der Job überschreitet sein Laufzeitfenster.", "Laufzeit und Abhängigkeiten des Jobs prüfen."),
    "timer_success_overdue": ("Der letzte belegte Erfolg liegt zu lange zurück.", "Letzten erfolgreichen Joblauf und Erfolgsmarker prüfen."),
    "mount_missing": ("Der erwartete Datenmount fehlt oder entspricht dem Profil nicht.", "Mount und Ziel prüfen, bevor der Dienst lokal schreibt."),
    "mount_read_only": ("Der Datenmount ist schreibgeschützt.", "Dateisystemzustand und Ursache der Schreibsperre prüfen."),
    "mount_capacity": ("Die für Dienste verfügbare Kapazität ist knapp.", "Belegung und verfügbare Kapazität für den Mount prüfen."),
    "mount_inodes": ("Für neue Dateien stehen nur wenige Inodes bereit.", "Inode-Verbrauch und Ablage kleiner Dateien prüfen."),
    "mount_growth": ("Der beobachtete Kapazitätsverbrauch verkürzt die Reserve.", "Wachstum prüfen und Kapazitätsbedarf planen."),
    "interface_state": ("Der Linkzustand weicht von der Rolle ab.", "Interface, Linkpartner und gegebenenfalls den Bond prüfen."),
    "network_check": ("Eine freigegebene Netzprüfung ist fehlgeschlagen.", "Die fehlgeschlagene DNS-, Routen- oder Zielprüfung prüfen."),
    "oom_delta": ("Seit der letzten Vergleichsmessung gab es OOM-Ereignisse.", "Speicherbedarf und Limits der betroffenen Dienste prüfen."),
    "kernel_restart": ("Eine neuere Version für die laufende Kernelvariante ist installiert.",
                       "Installierte Kernelversion und Ziel für den nächsten geplanten Start prüfen."),
    "docker_stopped": ("Die Laufzeitquelle meldet einen gestoppten Container.", "Den freigegebenen Dienstalias und dessen Startzustand prüfen."),
    "docker_unhealthy": ("Der konfigurierte Healthcheck meldet einen Fehler.", "Den Betriebszustand des Dienstes prüfen."),
    "docker_oom": ("Die Laufzeitquelle meldet einen Speicherabbruch.", "Gemessenen Speicherbedarf und konfigurierte Limits prüfen."),
    "backup_rpo": ("Der letzte bestätigte Backup-Erfolg liegt außerhalb des festgelegten Ziels.", "Den freigegebenen Backupjob prüfen."),
    "docker_restarts": ("Der Neustartzähler der Instanz ist gestiegen.", "Die freigegebene Laufzeitquelle zur Neustartursache prüfen."),
    "backup_outcome": ("Die Backup-Quelle meldet einen fehlgeschlagenen Lauf oder Integritätstest.", "Backupjob und Integrität prüfen."),
    "reboot_signal": ("Ein Neustartsignal liegt vor.", "Den Anlass prüfen und ein Wartungsfenster festlegen."),
    "service_restart_signal": ("Ein Dienstneustartsignal liegt vor.", "Den freigegebenen Dienstneustart prüfen."),
    "apt_refresh": ("Die lokale Security-Kandidatenlage ist unklar.", "Letzten erfolgreichen APT-Refresh und Security-Index prüfen."),
    "package_fix": ("Debian führt eine Fixversion für das installierte Quellpaket.", "Den ermittelten Kandidaten prüfen und Update einplanen."),
}


def bounded(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def host_policy(value):
    defaults = {"roles": [], "timezone": "UTC", "reporting": "continuous", "expected_from": None, "offline": [],
                "maintenance": [], "services": {}, "timers": {}, "mounts": {}, "interfaces": {}, "kernel_package": None,
                "network_checks": [], "pilot_profile": None, "coverage_aliases": {}}
    if not isinstance(value, dict):
        raise ValueError("monitoring_policy")
    profile = defaults | value
    fields(profile, defaults)
    from .pilot_profile import PROFILE, profile_aliases
    if profile["pilot_profile"] not in (None, PROFILE):
        raise ValueError("pilot_profile")
    profile_aliases(profile["coverage_aliases"])
    if not isinstance(profile["roles"], list) or len(profile["roles"]) > 8 or any(
        not matches(role, ALIAS) for role in profile["roles"]
    ) or profile["reporting"] not in ("continuous", "on_demand"):
        raise ValueError("monitoring_role")
    if not matches(profile["timezone"], r"[A-Za-z0-9_+./-]{1,64}"):
        raise ValueError("monitoring_timezone")
    try:
        ZoneInfo(profile["timezone"])
    except ZoneInfoNotFoundError as error:
        raise ValueError("monitoring_timezone") from error
    if profile["expected_from"] is not None:
        timestamp(profile["expected_from"])
    for kind in ("offline", "maintenance"):
        windows = profile[kind]
        if not isinstance(windows, list) or len(windows) > 24:
            raise ValueError("monitoring_windows")
        for window in windows:
            fields(window, ("from", "until"))
            if timestamp(window["from"]) >= timestamp(window["until"]):
                raise ValueError("monitoring_window")
    if profile["kernel_package"] is not None and not matches(profile["kernel_package"], PACKAGE):
        raise ValueError("monitoring_kernel")
    if not isinstance(profile["network_checks"], list) or len(profile["network_checks"]) > MAX_CHECKS or not all(
        matches(alias, ALIAS) for alias in profile["network_checks"]
    ):
        raise ValueError("monitoring_network_checks")
    for kind in ("services", "timers", "mounts", "interfaces"):
        specs = profile[kind]
        if not isinstance(specs, dict) or len(specs) > MAX_CHECKS or any(not matches(alias, ALIAS) for alias in specs):
            raise ValueError("monitoring_aliases")
        profile[kind] = dict(specs)
        for alias, spec in specs.items():
            if not isinstance(spec, dict):
                raise ValueError("monitoring_check")
            if kind == "services":
                policy = {"mode": "optional", "restart_delta": 3} | spec
                fields(policy, ("mode", "restart_delta"))
                if policy["mode"] not in SERVICE_MODES or not bounded(policy["restart_delta"], 1, 100):
                    raise ValueError("monitoring_service")
            elif kind == "timers":
                policy = {"grace_seconds": 3600, "max_job_seconds": 3600} | spec
                fields(policy, ("interval_seconds", "grace_seconds", "max_job_seconds"))
                if not all(bounded(policy[key], 1, 30 * DAY) for key in policy):
                    raise ValueError("monitoring_timer")
            elif kind == "mounts":
                policy = {"required": True, "warn_bp": 8500, "critical_bp": 9500, "min_available_bytes": 1073741824,
                          "min_free_inodes": 1000} | spec
                fields(policy, ("required", "warn_bp", "critical_bp", "min_available_bytes", "min_free_inodes"))
                if type(policy["required"]) is not bool or not all(
                    bounded(policy[key], 1, 10000) for key in ("warn_bp", "critical_bp")
                ) or policy["warn_bp"] > policy["critical_bp"] or not all(
                    bounded(policy[key], 0, 2**63 - 1) for key in ("min_available_bytes", "min_free_inodes")
                ):
                    raise ValueError("monitoring_mount")
            else:
                policy = {"carrier": None, "network_check": None} | spec
                fields(policy, ("carrier", "network_check"))
                if policy["carrier"] is not None and type(policy["carrier"]) is not bool or (
                    policy["network_check"] is not None and not matches(policy["network_check"], ALIAS)
                ):
                    raise ValueError("monitoring_interface")
            profile[kind][alias] = policy
    return profile


def state_put(db, key, value):
    db.execute("INSERT INTO receiver_state VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (key, encode(value).decode("ascii")))


def state_get(db, key):
    row = db.execute("SELECT value FROM receiver_state WHERE key=?", (key,)).fetchone()
    return decode(row[0].encode("ascii")) if row else None


def record_route(db, config, instant, status):
    from .fleet_receiver import bind_environment

    bind_environment(db, config)
    state_put(db, "mail_route", {"status": status, "at": iso(instant)})


def inside(windows, instant):
    return any(timestamp(row["from"]) <= instant < timestamp(row["until"]) for row in windows)


def elapsed(at, current, seconds):
    return at is not None and (current - timestamp(at)).total_seconds() > seconds


def observation_index(report, name):
    monitoring = report.get("monitoring", {})
    rows = {row["alias"]: row for row in monitoring.get(name, [])}
    if name == "mounts":
        rows.update((row["alias"], row) for row in monitoring.get("host_mounts", []))
    return rows


def disk_trend(current, earlier):
    rows = [*earlier, current]
    if len(rows) < 3 or any(
        row["status"] != "ok" or row["same_mount"] is not True or row["filesystem"] != current["filesystem"]
        or row.get("measurement_scope") != current.get("measurement_scope")
        or row["total_bytes"] != current["total_bytes"] or row["available_bytes"] is None for row in rows
    ):
        return None
    times = [timestamp(row["observed_at"]) for row in rows]
    sizes = [row["available_bytes"] for row in rows]
    if any(not 21600 <= (b - a).total_seconds() <= 54 * 3600 for a, b in zip(times, times[1:])):
        return None
    losses = [a - b for a, b in zip(sizes, sizes[1:])]
    if max(losses) <= 0:
        return {"remaining_seconds": None, "samples": len(rows), "growing": False}
    if min(losses) <= 0 or max(losses) > 3 * min(losses):
        return None
    return {"remaining_seconds": int(sizes[-1] * (times[-1] - times[0]).total_seconds() / (sizes[0] - sizes[-1])),
            "samples": len(rows), "growing": True}


def native_checks(add, report, previous, profile, instant, maintenance):
    """Supply positive and contrary evidence for each configured native check."""
    for kind in ("services", "timers", "mounts", "interfaces"):
        observed = observation_index(report, kind)
        preceding = [observation_index(item, kind) for item in previous[:2]]
        for alias, spec in profile[kind].items():
            row = observed.get(alias)
            if row is None or row["status"] in ("error", "not_available") or elapsed(row["observed_at"], instant, 36 * 3600):
                continue
            at = row["observed_at"]

            def put(code, fault, evidence, *, high=False, when=at):
                add(kind, alias, code, fault, evidence, when, severity="high" if high else "medium")

            if kind == "services":
                mode, active, load = spec["mode"], row["active"], row["load"]
                complete_job = row["finished_at"] and row["started_at"] and row["finished_at"] >= row["started_at"]
                fault = None
                if mode == "required" and load is not None and active not in (None, "activating", "deactivating"):
                    fault = load != "loaded" or active != "active"
                elif mode == "socket" and row["socket_active"] is not None:
                    fault = row["socket_active"] != "active" or active == "failed"
                elif mode == "oneshot":
                    if active == "failed":
                        fault = True
                    elif complete_job and row["result"] is not None:
                        fault = row["result"] != "success"
                elif mode in ("off", "maintenance") and active is not None and not (mode == "maintenance" and maintenance):
                    fault = active in ("active", "activating")
                put("service_state", fault, {"mode": mode, "load": load, "active": active, "socket_active": row["socket_active"],
                                             "result": row["result"], "exit_status": row["exit_status"]}, high=True)
                old = preceding[0].get(alias, {}) if preceding else {}
                old_count, new_count = old.get("restart_count"), row["restart_count"]
                boot = report.get("monitoring", {}).get("system") or {}
                old_system = previous[0]["modules"]["system"]["records"] if previous else []
                new_system = report["modules"]["system"]["records"]
                uptime = new_system[0]["values"]["uptime_seconds"] if new_system else None
                old_uptime = old_system[0]["values"]["uptime_seconds"] if old_system else None
                if mode in ("required", "socket") and old.get("status") == row["status"] == "ok" and (
                    old_count is not None and new_count is not None and new_count >= old_count and
                    boot.get("boot_changed") is False and boot.get("counter_reset") is False and
                    uptime is not None and old_uptime is not None and
                    3600 <= (separation := (timestamp(at) - timestamp(old["observed_at"])).total_seconds()) <= 54 * 3600
                    and abs(uptime - old_uptime - separation) <= 300
                ):
                    delta = new_count - old_count
                    put("service_restarts", delta >= spec["restart_delta"], {"restart_delta": delta})
            elif kind == "timers":
                timer_checks(put, row, spec, instant)
            elif kind == "mounts":
                mount_checks(put, row, spec, [past.get(alias) for past in reversed(preceding)])
            elif spec["carrier"] is not None and row["carrier"] is not None:
                put("interface_state", row["carrier"] != spec["carrier"],
                    {"carrier": row["carrier"], "expected_carrier": spec["carrier"], "state": row["state"]})


def timer_checks(put, row, spec, instant):
    evidence = {key: row[key] for key in ("last_trigger_at", "next_trigger_at", "next_clock", "persistent")}
    limit = spec["interval_seconds"] + spec["grace_seconds"]
    active, load = row["active"], row["load"]
    if load is not None and active is not None:
        if load != "loaded" or active in ("inactive", "failed"):
            put("timer_cadence", True, {**evidence, "active": active, "load": load})
        elif active == "active" and row["last_trigger_at"]:
            put("timer_cadence", elapsed(row["last_trigger_at"], instant, limit), evidence)
        elif active == "active" and elapsed(row["active_since"], instant, limit):
            put("timer_cadence", True, {**evidence, "active_since": row["active_since"]})
    put("timer_target", None if row["job_matches"] is None else not row["job_matches"], {"matches": row["job_matches"]})
    if row["job_matches"] is not True:
        return
    start, finish, outcome = row["job_started_at"], row["job_finished_at"], row["job_result"]
    if row["job_active"] == "failed" or (start and finish and finish >= start and outcome is not None):
        put("timer_failure", row["job_active"] == "failed" or outcome != "success",
            {"job_result": outcome, "exit_status": row["job_exit_status"], "job_finished_at": finish}, high=True)
    if start and row["job_active"] in ("active", "activating"):
        put("timer_long", elapsed(start, instant, spec["max_job_seconds"]), {"job_started_at": start})
    elif start and finish and finish >= start and row["job_active"] is not None:
        put("timer_long", False, {"job_finished_at": finish})
    if row["last_success_at"] is not None:
        put("timer_success_overdue", elapsed(row["last_success_at"], instant, limit),
            {"last_success_at": row["last_success_at"], "target_seconds": limit})


def mount_checks(put, row, spec, previous):
    scope = row.get("measurement_scope")
    if scope in ("unknown", "container_namespace", "collector_namespace"):
        return
    if spec["required"] and row["matches"] is not None and row["status"] == "ok":
        put("mount_missing", not row["matches"], {"present": row["present"], "matches": row["matches"],
                                                 "filesystem": row["filesystem"]}, high=True)
    if row["same_mount"] is not True:
        return
    if scope == "host":
        put("mount_read_only", row["read_only"], {"read_only": row["read_only"], "measurement_scope": scope}, high=True)
    total, free, available = (row[key] for key in ("total_bytes", "free_bytes", "available_bytes"))
    if total and free is not None and available is not None:
        used = max(0, total - free) * 10000 // total
        floor = spec["min_available_bytes"]
        short = available <= floor if floor else False
        warn, critical = spec["warn_bp"], spec["critical_bp"]
        fault = True if used >= warn or short else False if used < warn - min(warn, 200) and (
            not floor or available > floor + floor // 10
        ) else None
        put("mount_capacity", fault, {"used_bp": used, "available_bytes": available}, high=used >= critical and short)
    free_inodes, limit = row["free_inodes"], spec["min_free_inodes"]
    if free_inodes is not None and limit:
        fault = True if free_inodes <= limit else False if free_inodes > limit + limit // 10 else None
        put("mount_inodes", fault, {"free_inodes": free_inodes}, high=free_inodes == 0)
    trend = disk_trend(row, previous) if len(previous) == 2 and all(previous) else None
    if trend is not None:
        reserve = trend["remaining_seconds"]
        put("mount_growth", True if reserve is not None and reserve <= 7 * DAY else (
            False if reserve is None or reserve > 9 * DAY else None
        ), trend)


def apt_indexes_current(report, instant):
    apt = report["legacy"]["apt"]
    group = report["modules"]["apt_indexes"]
    updated = apt["index_updated_at"] if apt["index_evidence_status"] == "ok" else None
    indexes = [row for row in group["records"] if row["values"]["security"] is not None]
    release = debian_tracker.release_of(report)
    return bool(release and release + "-security" in apt["archive_codenames"] and updated and not group["omitted"]
                and any(row["values"]["security"] is True for row in indexes) and all(
        row["status"] == "ok" and archive_freshness(row["values"], timestamp(updated), instant)[0] == "ok" for row in indexes
    ))


def package_candidates(report, fixes, instant):
    monitor = report.get("monitoring", {}).get("apt", {})
    if report.get("delivery", {}).get("kind") == "operations":
        from .pilot_profile import approved_policy_current, indexes_current

        fresh = approved_policy_current(monitor, instant) and indexes_current(report, instant)
    else:
        fresh = apt_indexes_current(report, instant)
    suites = debian_tracker.release_suites(debian_tracker.release_of(report))
    observed = {(row["package"] + ":" + row["arch"]): row for row in monitor.get("candidates", [])}
    installed = {(row["package"] + ":" + row["arch"]): row for row in debian_tracker.inventory_rows(report)}
    for group in fixes:
        states = {}
        for binary in group["packages"]:
            local = observed.get(binary)
            state = "candidate_unknown"
            if local and local["installed"] == installed[binary]["installed"] and (
                report.get("delivery", {}).get("kind") != "operations" or fresh
            ):
                if local["held"]:
                    state = "held"
                elif fresh and local["candidate"] is not None and local["candidate_source"] == group["source_package"] and (
                    local["candidate_source_version"] is not None and track(local["candidate_source_version"])[1] == "base"
                    and local.get("candidate_suites") and set(local["candidate_suites"]) <= suites
                ):
                    if compare(local["candidate_source_version"], group["fix_version"]) < 0:
                        state = "candidate_older"
                    elif compare(local["candidate"], local["installed"]) > 0:
                        state = {"solvable": "candidate_solvable", "blocked": "dependency_blocked",
                                 "removals": "plan_removals", "unknown": "candidate_unknown"}[local["plan"]]
            states[state] = states.get(state, 0) + 1
        priority = ("held", "dependency_blocked", "plan_removals", "candidate_unknown", "candidate_older", "candidate_solvable")
        yield {**group, "candidate_state": next((state for state in priority if state in states), "candidate_unknown"),
               "binary_candidate_states": states, "indexes_current": fresh, "runtime_fix": "unknown"}


def kernel_evidence(report, selected):
    kernel = report["legacy"]["kernel"]
    rows = {row["package"]: row["version"] for row in kernel["installed"]}
    running = f"linux-image-{kernel['running']}" if kernel["running"] else None
    if running not in rows or kernel["truncated"] or backend() is None:
        return None
    pattern = r"linux-image-[0-9][0-9a-z.+~]*(?:-[0-9]+)?-([a-z][a-z0-9-]+)"
    variant = re.fullmatch(pattern, running)
    if variant is None:
        return None
    compatible = [name for name in rows if (match := re.fullmatch(pattern, name)) and match[1] == variant[1]]
    target = selected if selected is not None else max(compatible, key=cmp_to_key(lambda a, b: compare(rows[a], rows[b])))
    if target not in compatible:
        return None
    return compare(rows[target], rows[running]) > 0, {"running": rows[running], "target": rows[target], "variant": variant[1]}


def ancillary_checks(add, report, profile, instant):
    disclosed = set(profile["network_checks"]) | ({spec["network_check"] for spec in profile["interfaces"].values()} - {None})
    dns_states = {}
    dns_expected = set()
    for row in report["modules"]["network_checks"]["records"]:
        if row["alias"] not in disclosed:
            continue
        if row["expected"]["dns_ok"] is True:
            dns_expected.add(row["alias"])
        if row["status"] not in ("ok", "partial") or row["observed_at"] is None or timestamp(row["observed_at"]) > instant or (
            elapsed(row["observed_at"], instant, MAX_EXPORT_AGE)
        ):
            continue
        dns = row["values"]["dns_ok"]
        if dns is not None:
            dns_states[row["alias"]] = (dns, row["observed_at"])
        checks = {key: row["values"][key] for key in ("bond_up", "default_route", "reachable", "clock_synchronized")}
        check_values = [value for value in checks.values() if value is not None]
        if check_values:
            # A positive reading must cover all configured checks to close a prior incident.
            required = {key for key, value in row["expected"].items() if value is True and key in checks}
            target = required or set(checks)
            known = {key: value for key, value in checks.items() if key in target}
            fault = True if False in known.values() else False if all(value is True for value in known.values()) else None
            add("network", row["alias"], "network_check", fault, checks, row["observed_at"])
    failed = sorted(alias for alias, (ok, _) in dns_states.items() if not ok)
    if failed:
        add("network", "dns", "network_check", True, {"dns_ok": False, "failed_checks": failed},
            max(dns_states[alias][1] for alias in failed))
    elif dns_expected and dns_expected <= dns_states.keys():
        add("network", "dns", "network_check", False, {"dns_ok": True},
            min(dns_states[alias][1] for alias in dns_expected))
    kernel = kernel_evidence(report, profile["kernel_package"])
    if kernel:
        add("kernel", "kernel", "kernel_restart", kernel[0], kernel[1], report["collected_at"])
    signal = report["legacy"]["reboot"]
    if signal["status"] == "ok" and signal["marker_present"] is not None:
        add("reboot", "reboot", "reboot_signal", signal["marker_present"], {"marker_present": signal["marker_present"]},
            report["collected_at"])
    for row in report["modules"]["debian_support"]["records"]:
        if row["status"] == "ok" and row["values"]["restart_pending"] is not None and row["observed_at"] and not (
            elapsed(row["observed_at"], instant, MAX_EXPORT_AGE)
        ):
            add("reboot", row["alias"], "service_restart_signal", row["values"]["restart_pending"],
                {"restart_pending": row["values"]["restart_pending"]}, row["observed_at"])
    system = report.get("monitoring", {}).get("system") or {}
    if system.get("status") == "ok" and system.get("oom_kills_delta") is not None and system["window_seconds"] >= 900:
        delta = system["oom_kills_delta"]
        add("system", "system", "oom_delta", delta > 0, {"oom_kills_delta": delta, "window_seconds": system["window_seconds"]},
            system["observed_at"])


def module_status(report, profile, instant, report_fresh):
    observed = {}
    for name, group in report["modules"].items():
        present = [row["observed_at"] for row in group["records"] if row["observed_at"]]
        latest = max(present, default=None)
        stale = latest and (not report_fresh or elapsed(latest, instant, MAX_EXPORT_AGE))
        observed[name] = {"status": "stale" if stale else group["status"], "source_status": group["status"],
                          "observed_at": latest, "omitted": group["omitted"]}
    checks = {}
    for group in ("services", "timers", "mounts", "interfaces"):
        rows = observation_index(report, group)
        checks[group] = {
            alias: {"observed_at": rows.get(alias, {}).get("observed_at"),
                    "status": "stale" if alias in rows and not report_fresh else rows.get(alias, {}).get("status", "not_configured")}
            for alias in profile[group]
        }
    return observed, checks


def packages_for(add, report, tracker, instant):
    analysis = debian_tracker.evaluate(report, tracker, group_fixes=True)
    if analysis["status"] == "not_available":
        return analysis, []
    fixes = list(package_candidates(report, analysis.pop("grouped_fixes"), instant))
    for fix in fixes:
        state = fix["candidate_state"]
        if state not in ("candidate_solvable", "held", "dependency_blocked", "plan_removals"):
            continue
        at = report["collected_at"]
        evidence = {key: fix[key] for key in ("source_package", "fix_version", "cve_count", "packages",
                    "candidate_state", "indexes_current", "runtime_fix")}
        step = {
            "held": "Prüfen, weshalb das Paket gehalten wird, und die Freigabe mit dem Betreiber klären.",
            "dependency_blocked": "Blockierende Paketabhängigkeiten im freigegebenen APT-Plan prüfen.",
            "plan_removals": "Die im APT-Plan vorgesehenen Paketentfernungen vor einer Freigabe prüfen.",
        }.get(state)
        add("apt", fix["source_package"], "package_fix", True, evidence, at, discriminator=fix["fix_version"],
            severity="high" if fix["urgency"] == "high" and state == "candidate_solvable" else "medium",
            recommendation=step)
    return analysis, fixes


def resolve_package_incidents(active, host, report, add):
    versions = {row["package"] + ":" + row["arch"]: row for row in debian_tracker.inventory_rows(report)}
    suites = debian_tracker.release_suites(debian_tracker.release_of(report))
    for incident in active.values():
        if incident["host_id"] != host or incident["code"] != "package_fix":
            continue
        evidence = incident["evidence"]
        source, fix = evidence["source_package"], evidence["fix_version"]
        matching = [versions.get(name) for name in evidence["packages"]]
        if matching and all(row and row.get("archive_source_match") and row.get("source_package") == source and (
            suites.intersection(row.get("archive_suites", ())) and track(row["source_version"])[1] == "base"
            and compare(row["source_version"], fix) >= 0
        ) for row in matching):
            add("apt", source, "package_fix", False, {"installed_fix": fix}, report["collected_at"], discriminator=fix)


def reconcile(db, active, candidates, environment, instant, notify):
    transitions = []
    deferred = 0
    for key, current in sorted(candidates.items(), key=lambda entry: (not entry[1]["fault"], -RANK[entry[1]["severity"]], entry[0])):
        before = active.get(key)
        if before and current["observed_at"] < before["observed_at"]:
            continue
        if current["fault"]:
            raised = before and RANK[current["severity"]] > RANK[before["severity"]]
            state = "escalated" if raised else "opened" if before is None else None
        else:
            if not before or current["observed_at"] <= before["observed_at"]:
                continue
            state = "resolved"
        if state and (len(transitions) >= MAX_TRANSITIONS or before is None and len(active) >= MAX_INCIDENTS):
            deferred += 1
            continue
        if current["fault"]:
            if before and RANK[before["severity"]] > RANK[current["severity"]]:
                current["severity"] = before["severity"]
            active[key] = current
            db.execute("INSERT INTO incidents VALUES (?,?) ON CONFLICT(id) DO UPDATE SET details=excluded.details",
                       (key, encode(current)))
        else:
            del active[key]
            db.execute("DELETE FROM incidents WHERE id=?", (key,))
        if state and notify:
            transitions.append({"incident_id": key, "environment": environment, "transition": state,
                                "evaluated_at": iso(instant), **{field: value for field, value in current.items()
                                                               if field != "fault"}})
    return transitions, deferred


def monitor(db, config, instant, tracker):
    from .fleet_receiver import bind_environment, expire, timeline

    db.execute("BEGIN IMMEDIATE")
    environment = bind_environment(db, config)
    expire(db, instant, config["retention_days"])
    first = state_get(db, "monitor_started")
    if first is None:
        first = iso(instant)
        state_put(db, "monitor_started", first)
    route = state_get(db, "mail_route")
    route_fresh = route and route["status"] == "ok" and not elapsed(route["at"], instant, 36 * 3600)
    active = {key: decode(raw) for key, raw in db.execute("SELECT id,details FROM incidents")}
    candidates = {}

    def recorder(host):
        def add(module, alias, code, fault, evidence, at, *, severity="medium", discriminator="", recommendation=None):
            if fault is None:
                return
            key = "|".join((host or "", module, alias, code, discriminator))
            impact, step = ACTION[code]
            candidates[key] = {"host_id": host, "module": module, "alias": alias, "code": code, "fault": fault,
                               "observed_at": at, "severity": severity, "evidence": evidence, "impact": impact,
                               "recommendation": recommendation or step}
        return add

    receiver = recorder(None)
    route_status = "ok" if route_fresh else "error" if route and route["status"] == "error" else (
        "stale" if route else "not_available"
    )
    receiver("receiver", "mail", "route_gap", route_status != "ok",
             {"status": route_status, "last_attempt_at": route["at"] if route else None}, iso(instant))
    hosts = []
    tracker_needed = False
    tracker_worked = False
    version_gap = False
    for host, settings in sorted(config["hosts"].items()):
        if settings.get("monitoring") is None:
            continue
        profile = settings["monitoring"]
        reports = timeline(db, host, instant, settings, 3)
        report = reports[0] if reports else None
        collected = report["collected_at"] if report else None
        delivered = db.execute("SELECT at FROM host_delivery WHERE host=?", (host,)).fetchone()
        limit = settings["expected_interval_seconds"]
        offline = inside(profile["offline"], instant)
        maintenance = inside(profile["maintenance"], instant)
        suppressed = offline or maintenance
        add = (lambda *_args, **_kwargs: None) if suppressed else recorder(host)
        last = collected or profile["expected_from"] or first
        if profile["expected_from"] is not None:
            last = max(last, profile["expected_from"])
        latest_good = bool(collected and not elapsed(collected, instant, limit))
        reactivation = max((window["until"] for window in profile["offline"] if timestamp(window["until"]) <= instant),
                           default=None)
        if reactivation:
            last = max(last, reactivation)
        if profile["reporting"] == "continuous" and route_fresh and timestamp(last) <= instant:
            add("delivery", host, "report_missing", True if elapsed(last, instant, limit) else False if latest_good else None,
                {"last_valid_report_at": collected, "last_delivery_at": delivered[0] if delivered else None,
                 "expected_interval_seconds": limit}, iso(instant), severity="high")
        status = {"host_id": host, "roles": profile["roles"], "last_valid_report_at": collected,
                  "last_delivery_at": delivered[0] if delivered else None, "fresh_report": latest_good,
                  "offline": offline, "maintenance": maintenance, "modules": {}, "checks": {}}
        if report:
            status["modules"], status["checks"] = module_status(report, profile, instant, latest_good)
            if "inventory_reference_status" in report:
                status["inventory_reference_status"] = report["inventory_reference_status"]
                status["package_security"] = {"status": "not_available"}
            if "cron" in report.get("monitoring", {}):
                status["cron"] = []
                for row in report["monitoring"]["cron"]:
                    stale = row["observed_at"] and (
                        not latest_good or elapsed(row["observed_at"], instant, MAX_EXPORT_AGE)
                    )
                    status["cron"].append({**row, "status": "stale" if stale else row["status"]})
        if profile["pilot_profile"]:
            from .pilot_profile import approved_policy_current, coverage, docker_aliases, docker_state, indexes_current, storage_history
            status["coverage"] = coverage(report, profile, instant, latest_good)
            if latest_good:
                apt_policy = report.get("monitoring", {}).get("apt", {})
                policy_observed = apt_policy.get("observed_at")
                current_indexes = indexes_current(report, instant)
                usable = current_indexes and approved_policy_current(apt_policy, instant)
                candidate_count = len(apt_policy.get("candidates", ()))
                state = "unknown" if not usable else "partial" if apt_policy["status"] != "ok" else (
                    "observed_candidates" if candidate_count else "none_in_evaluated_scope"
                )
                status["apt_policy"] = {"status": state, "candidate_count": candidate_count if usable else None,
                                        "index_current": current_indexes, "observed_at": policy_observed}
                status["docker_roles"] = [docker_state(report, alias, instant)
                                         for alias in docker_aliases(report, profile["coverage_aliases"].get("docker_containers", []), instant)]
                snapshot = report.get("inventory", {}).get("docker", {}).get("snapshot") or {}
                if "coverage" in snapshot:
                    status["docker_discovery"] = {**snapshot["coverage"], "observed_at": snapshot["observed_at"],
                                                  "source_status": report["inventory"]["docker"]["status"]}
                status["storage_categories"] = storage_history(
                    reports, profile["coverage_aliases"].get("storage_categories", []), instant
                )
                for docker in status["docker_roles"]:
                    at = docker["runtime_observed_at"]
                    if at is None:
                        continue
                    runtime = docker["runtime"]
                    stopped = True if runtime in ("dead", "stopped") else False if runtime == "running" else None
                    add("docker", docker["alias"], "docker_stopped", stopped, {"runtime": runtime}, at)
                    health = docker["health"]
                    add("docker", docker["alias"], "docker_unhealthy",
                        True if health == "unhealthy" else False if health == "healthy" else None, {"health": health}, at)
                    add("docker", docker["alias"], "docker_oom", docker["oom_killed"],
                        {"oom_killed": docker["oom_killed"], "exit_status": docker["exit_status"]}, at)
                    if reports[1:] and docker["started_at"] and docker["restart_count"] is not None:
                        prior = docker_state(reports[1], docker["alias"], timestamp(reports[1]["collected_at"]))
                        previous_count = prior["restart_count"]
                        if (prior["started_at"] == docker["started_at"] and previous_count is not None
                                and docker["restart_count"] >= previous_count and prior["runtime_observed_at"] < at):
                            delta = docker["restart_count"] - previous_count
                            add("docker", docker["alias"], "docker_restarts", delta > 0, {"restart_delta": delta}, at)
                for backup in report["modules"]["backups"]["records"]:
                    if backup["alias"] not in profile["coverage_aliases"].get("backups", []) or (
                        backup["status"] not in ("ok", "partial") or not backup["observed_at"]
                        or not 0 <= (instant - timestamp(backup["observed_at"])).total_seconds() < MAX_EXPORT_AGE
                    ):
                        continue
                    values = backup["values"]
                    limit_seconds = settings["backup_max_age_seconds"]
                    success = values["last_success_at"]
                    evidence = {"last_success_at": success, "max_age_seconds": limit_seconds}
                    if success is not None and timestamp(success) <= instant:
                        add("backups", backup["alias"], "backup_rpo", elapsed(success, instant, limit_seconds),
                            evidence, backup["observed_at"])
                    outcome, integrity = values["outcome"], values["integrity"]
                    failure = True if "failure" in (outcome, integrity) else False if outcome == integrity == "success" else None
                    add("backups", backup["alias"], "backup_outcome", failure,
                        {"outcome": outcome, "integrity": integrity,
                         "last_restore_success_at": values["last_restore_success_at"]}, backup["observed_at"])
        if latest_good:
            native_checks(add, report, reports[1:], profile, instant, maintenance)
            ancillary_checks(add, report, profile, instant)
            apt = report["legacy"]["apt"]
            if apt["status"] != "not_configured":
                current = apt_indexes_current(report, instant)
                add("apt", "indexes", "apt_refresh", not current,
                    {"last_successful_refresh": apt["index_updated_at"], "indexes_current": current}, collected)
            if debian_tracker.inventory_rows(report) or (
                report.get("inventory", {}).get("packages", {}).get("coverage") is not None
            ):
                tracker_needed = True
                try:
                    summary, fixes = packages_for(add, report, tracker, instant)
                    tracker_worked |= summary["status"] != "not_available"
                    version_gap |= tracker is not None and summary["status"] == "not_available"
                    status["package_security"] = {
                        "status": summary["status"], "coverage": summary["coverage"],
                        "package_count": summary["package_count"],
                        "tracker_published_at": summary["tracker_published_at"], "version_backend": summary["version_backend"],
                        "grouped_fixes": fixes[:128], "groups_omitted": max(0, len(fixes) - 128),
                    }
                    if backend() is not None:
                        resolve_package_incidents(active, host, report, add)
                except (OSError, ValueError, SystemError, subprocess.SubprocessError):
                    version_gap = True
                    status["package_security"] = {"status": "not_available"}
        hosts.append(status)
    if tracker_needed:
        tracker_health = state_get(db, "tracker_refresh")
        fault = not tracker_worked or version_gap or (tracker_health and tracker_health["status"] == "error")
        receiver("receiver", "tracker", "tracker_gap", bool(fault), {"tracker_available": tracker is not None,
                 "comparison_available": tracker_worked and not version_gap,
                 "last_attempt_at": tracker_health["at"] if tracker_health else None}, iso(instant))
    notify = environment == "production" or config.get("notify_sandbox", False)
    events, pending = reconcile(db, active, candidates, environment, instant, notify)
    return {"schema_version": 1, "environment": environment, "assessed_at": iso(instant), "mail_route": route_status,
            "hosts": hosts, "events": events, "deferred_transitions": pending, "active_incidents": len(active)}
