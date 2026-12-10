"""Read the native observations selected by a v3 monitoring profile."""
import os
import re
import subprocess
import time
from datetime import datetime, timedelta, timezone

from .collectors import LOCAL_FILESYSTEMS, mount_entries, protected_observation, read_export, run_worker
from .contracts import ALIAS, export_spec, fields, matches, now, path_value, timestamp
from .fleet_contract import SYSTEM_STATES
from .metrics import SYSTEMD, dbus
from .monitoring_contract import FILESYSTEMS, JOB_RESULTS, MAX_CHECKS, SUB_STATES, UNIT_FILE_STATES, UNIT_STATES

UNIT_NAME = r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,95}"
UNIT_PROPERTIES = "LoadState,ActiveState,SubState,UnitFileState,ActiveEnterTimestamp"
SERVICE_PROPERTIES = "NRestarts,Result,ExecMainCode,ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp"
TIMER_PROPERTIES = "Unit,Persistent"
UTC = timezone.utc


def profile_for(profile):
    if not isinstance(profile, dict):
        raise ValueError("monitoring_type")
    profile = {"cron": {}, "host_mount_export": None, "docker_roles": [], "apt_policy": None,
               "local_certificates": {}, **profile}
    fields(profile, ("services", "timers", "mounts", "cron", "host_mount_export", "docker_roles", "apt_policy",
                     "local_certificates"))
    certs = profile["local_certificates"]
    if not isinstance(certs, dict) or len(certs) > MAX_CHECKS or any(
        not matches(alias, ALIAS) or not matches(path, r"/etc/letsencrypt/live/[A-Za-z0-9][A-Za-z0-9.-]{0,252}/cert\.pem")
        for alias, path in certs.items()
    ):
        raise ValueError("certificate_scope")
    roles = profile["docker_roles"]
    if not isinstance(roles, list) or len(roles) > MAX_CHECKS or not all(matches(alias, ALIAS) for alias in roles) or (
        len(roles) != len(set(roles))
    ):
        raise ValueError("docker_roles")
    if profile["apt_policy"] is not None:
        export_spec(profile["apt_policy"])
    mount_export = profile["host_mount_export"]
    if mount_export is not None:
        export_spec(mount_export)
        if mount_export["uid"] == 0:
            raise ValueError("mount_export_owner")
    for name in ("services", "timers", "mounts"):
        group = profile[name]
        if not isinstance(group, dict) or len(group) > MAX_CHECKS or any(not matches(alias, ALIAS) for alias in group):
            raise ValueError("monitoring_aliases")
    for spec in profile["services"].values():
        fields(spec, ("unit", "socket"))
        if not matches(spec["unit"], UNIT_NAME + r"\.service") or (
            spec["socket"] is not None and not matches(spec["socket"], UNIT_NAME + r"\.socket")
        ):
            raise ValueError("monitoring_service")
    for spec in profile["timers"].values():
        fields(spec, ("unit", "job", "success"))
        if not matches(spec["unit"], UNIT_NAME + r"\.timer") or not matches(spec["job"], UNIT_NAME + r"\.service"):
            raise ValueError("monitoring_timer")
        if spec["success"] is not None:
            export_spec(spec["success"])
    for spec in profile["mounts"].values():
        fields(spec, ("path", "filesystem"))
        path_value(spec["path"])
        if spec["filesystem"] is not None and spec["filesystem"] not in FILESYSTEMS:
            raise ValueError("monitoring_mount")
    from .cron import sources_for

    sources_for(profile["cron"])
    return profile


def observation(alias, status, keys, **values):
    return {"alias": alias, "observed_at": now(), "status": status, **(dict.fromkeys(keys) | values)}


def enum_value(value, allowed):
    normalized = value.replace("-", "_") if value is not None else None
    return normalized if normalized in allowed else None


def natural(value, maximum=2**63 - 1):
    return int(value) if isinstance(value, str) and value.isascii() and value.isdecimal() and (
        len(value) <= 19 and int(value) <= maximum
    ) else None


def iso(instant):
    return instant.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def usec_utc(value):
    if type(value) is int and 0 < value < 253402300800000000:
        return iso(datetime.fromtimestamp(value // 1_000_000, UTC))
    return None


def unix_stamp(value):
    match = re.fullmatch(r"@([0-9]{1,12})(?:\.[0-9]{1,6})?", value or "")
    return usec_utc(int(match[1]) * 1_000_000) if match else None


def unit_properties(unit, selected):
    output = subprocess.run(
        ["/usr/bin/systemctl", "show", "--all", "--no-pager", "--timestamp=unix",
         f"--property={selected}", "--", unit],
        capture_output=True, timeout=1.5, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"},
    )
    if len(output.stdout) > 4096:
        raise ValueError("unit_output")
    values = {}
    allowed = selected.split(",")
    for line in output.stdout.decode("ascii").splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in allowed or key in values:
            raise ValueError("unit_property")
        values[key] = value
    if output.returncode != 0 and values.get("LoadState") != "not-found":
        raise ValueError("unit_read")
    return values


def service_values(props):
    return {
        "load": enum_value(props.get("LoadState"), UNIT_STATES),
        "active": enum_value(props.get("ActiveState"), SYSTEM_STATES["enum"]),
        "sub": enum_value(props.get("SubState"), SUB_STATES),
        "enablement": enum_value(props.get("UnitFileState"), UNIT_FILE_STATES),
        "active_since": unix_stamp(props.get("ActiveEnterTimestamp")),
        "restart_count": natural(props.get("NRestarts")),
        "result": enum_value(props.get("Result"), JOB_RESULTS),
        "exit_status": natural(props.get("ExecMainStatus"), 255) if props.get("ExecMainCode") == "1" else None,
        "started_at": unix_stamp(props.get("ExecMainStartTimestamp")),
        "finished_at": unix_stamp(props.get("ExecMainExitTimestamp")),
    }


SERVICE_KEYS = ("load", "active", "sub", "enablement", "active_since", "restart_count", "result", "exit_status",
                "started_at", "finished_at", "socket_active")
TIMER_KEYS = ("load", "active", "active_since", "persistent", "job_matches", "last_trigger_at", "next_trigger_at", "next_clock",
              "job_active", "job_result", "job_exit_status", "job_started_at", "job_finished_at", "last_success_at")
MOUNT_KEYS = ("present", "matches", "filesystem", "read_only", "total_bytes", "free_bytes", "available_bytes",
              "total_inodes", "free_inodes", "same_mount")
KEYS = {"services": SERVICE_KEYS, "timers": TIMER_KEYS, "mounts": MOUNT_KEYS}


def services(rows):
    result = []
    for alias, spec in rows.items():
        try:
            values = service_values(unit_properties(spec["unit"], UNIT_PROPERTIES + "," + SERVICE_PROPERTIES))
            if spec["socket"] is not None:
                try:
                    props = unit_properties(spec["socket"], "LoadState,ActiveState")
                    values["socket_active"] = enum_value(props.get("ActiveState"), SYSTEM_STATES["enum"])
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass
            known = values["active"] is not None and values["load"] is not None
            if spec["socket"] is not None and values.get("socket_active") is None:
                known = False
            result.append(observation(alias, "ok" if known else "partial", SERVICE_KEYS, **values))
        except (OSError, ValueError, subprocess.SubprocessError):
            result.append(observation(alias, "error", SERVICE_KEYS))
    return result


def timer_clocks(unit):
    path = dbus("call", SYSTEMD, "/org/freedesktop/systemd1", f"{SYSTEMD}.Manager", "GetUnit", "s", unit)
    if isinstance(path, list) and len(path) == 1:
        path = path[0]
    if not matches(path, r"/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+"):
        raise ValueError("timer_dbus_path")
    times = {}
    for name in ("LastTriggerUSec", "NextElapseUSecRealtime", "NextElapseUSecMonotonic"):
        try:
            value = dbus("get-property", SYSTEMD, path, f"{SYSTEMD}.Timer", name)
            times[name] = value[0] if isinstance(value, list) and len(value) == 1 else value
        except (OSError, ValueError, subprocess.SubprocessError, KeyError):
            continue
    last = usec_utc(times.get("LastTriggerUSec"))
    realtime = usec_utc(times.get("NextElapseUSecRealtime"))
    monotonic = times.get("NextElapseUSecMonotonic")
    candidates = []
    if realtime is not None:
        candidates.append((realtime, "realtime"))
    if type(monotonic) is int and 0 < monotonic < 2**63 - 1:
        delta = monotonic - time.monotonic_ns() // 1000
        if abs(delta) <= 366 * 86400 * 1000000:
            candidates.append((iso(datetime.now(UTC) + timedelta(microseconds=delta)), "monotonic"))
    target, clock = min(candidates, default=(None, None))
    return {"last_trigger_at": last, "next_trigger_at": target, "next_clock": clock}


def timer_success(spec):
    value = read_export(spec, ("last_success_at",))["last_success_at"]
    if timestamp(value) > datetime.now(UTC):
        raise ValueError("future_marker")
    return value


def timers(rows):
    result = []
    for alias, spec in rows.items():
        try:
            props = unit_properties(spec["unit"], "LoadState,ActiveState,ActiveEnterTimestamp," + TIMER_PROPERTIES)
        except (OSError, ValueError, subprocess.SubprocessError):
            result.append(observation(alias, "error", TIMER_KEYS))
            continue
        values = {
            "load": enum_value(props.get("LoadState"), UNIT_STATES),
            "active": enum_value(props.get("ActiveState"), SYSTEM_STATES["enum"]),
            "active_since": unix_stamp(props.get("ActiveEnterTimestamp")),
            "persistent": {"yes": True, "no": False}.get(props.get("Persistent")),
            "job_matches": props["Unit"] == spec["job"] if props.get("Unit") else None,
        }
        try:
            if values["load"] == "loaded":
                values.update(timer_clocks(spec["unit"]))
            if values["job_matches"]:
                job = service_values(unit_properties(spec["job"], UNIT_PROPERTIES + "," + SERVICE_PROPERTIES))
                if job["load"] == "loaded":
                    values.update({f"job_{key}": job[key] for key in ("active", "result", "exit_status", "started_at", "finished_at")})
        except (OSError, ValueError, subprocess.SubprocessError, KeyError):
            pass
        _, marker = protected_observation(spec["success"], timer_success)
        started, finished = values.get("job_started_at"), values.get("job_finished_at")
        if values.get("job_result") == "success" and values.get("job_exit_status") == 0 and started and finished and (
            started <= finished <= now()
        ):
            marker = max(marker or finished, finished)
        values["last_success_at"] = marker
        complete = values["load"] is not None and values["active"] is not None and (
            values["load"] != "loaded" or values["job_matches"] is False or values.get("job_active") is not None
        )
        result.append(observation(alias, "ok" if complete else "partial", TIMER_KEYS, **values))
    return result


def mounts(rows, scope="collector_namespace"):
    return [{**row, "measurement_scope": scope} for row in mount_observations(rows)]


def mount_observations(rows):
    result = []
    table = mount_entries(spec["path"] for spec in rows.values())
    for alias, spec in rows.items():
        path, expected = spec["path"], spec["filesystem"]
        current = table.get(path, [])
        if not current:
            result.append(observation(alias, "ok", MOUNT_KEYS, present=False, matches=False))
            continue
        if len(current) != 1:
            result.append(observation(alias, "partial", MOUNT_KEYS, present=True))
            continue
        mount = current[0]
        _, device, filesystem = mount
        fs = filesystem if filesystem in FILESYSTEMS else None
        matching = filesystem == expected if expected is not None else filesystem in LOCAL_FILESYSTEMS
        if not matching:
            result.append(observation(alias, "ok", MOUNT_KEYS, present=True, matches=False, filesystem=fs))
            continue
        try:
            if os.path.realpath(path) != path:
                raise ValueError("mount_path")
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                dev = os.fstat(fd).st_dev
                counts = os.fstatvfs(fd)
                from .mount_observer import mount_id
                stable = mount_id(fd) == mount[0] and f"{os.major(dev)}:{os.minor(dev)}" == device and (
                    mount_entries([path]).get(path) == current
                )
            finally:
                os.close(fd)
            if not stable:
                result.append(observation(alias, "partial", MOUNT_KEYS, present=True, filesystem=fs, same_mount=False))
                continue
            result.append(observation(alias, "ok", MOUNT_KEYS, present=True, matches=True, filesystem=fs, same_mount=True,
                read_only=bool(counts.f_flag & os.ST_RDONLY), total_bytes=counts.f_blocks * counts.f_frsize,
                free_bytes=counts.f_bfree * counts.f_frsize, available_bytes=counts.f_bavail * counts.f_frsize,
                total_inodes=counts.f_files or None, free_inodes=counts.f_favail if counts.f_files else None))
        except (OSError, ValueError):
            result.append(observation(alias, "partial", MOUNT_KEYS, present=True, matches=True, filesystem=fs))
    return result


def collect(profile, apt, sample_state, instant, system, interfaces, interface_names, options_identity=None):
    from .sampling import monitoring_windows

    observed = {}
    for group in ("services", "timers", "mounts"):
        specs = profile[group]
        try:
            observed[group] = run_worker("monitor_" + group, specs, 28) if specs else []
        except (OSError, ValueError, subprocess.SubprocessError):
            observed[group] = [observation(alias, "error", KEYS[group]) for alias in specs]
            if group == "mounts":
                for row in observed[group]:
                    row["measurement_scope"] = "unknown"
    if profile.get("host_mount_export") is not None:
        from .mount_observer import read_mount_export
        observed["host_mounts"] = read_mount_export(profile, instant, options_identity)
    cron = profile.get("cron", {})
    if cron:
        from .cron import unavailable

        try:
            observed["cron"] = run_worker("monitor_cron", cron, 12)
        except (OSError, ValueError, subprocess.SubprocessError):
            observed["cron"] = [unavailable(alias, spec["kind"], "error") for alias, spec in sorted(cron.items())]
    system_window, interface_windows = monitoring_windows(sample_state, instant, system, interfaces, interface_names)
    return {"version": 1, **observed, "system": system_window, "interfaces": interface_windows, "apt": apt}
