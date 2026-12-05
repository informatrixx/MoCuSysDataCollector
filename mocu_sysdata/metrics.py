"""Small, fixed Linux readers. No process, payload or configuration inventory."""
import json
import os
import re
import subprocess
import time
from pathlib import Path

from .collectors import local_mounts
from .contracts import now
from .fleet_contract import PRESSURE, record


def read_text(path, maximum=16384):
    with open(path, encoding="ascii") as stream:
        text = stream.read(maximum + 1)
    if len(text) > maximum:
        raise ValueError("limit")
    return text


def number(path, maximum=128):
    return int(read_text(path, maximum).strip())


def cpu_ticks():
    with open("/proc/stat", "rb") as stream:
        fields = stream.readline(512).split()
    if fields[0] != b"cpu" or len(fields) < 6:
        raise ValueError("cpu")
    return tuple(int(value) for value in fields[1:9])


def key_values(path, keys, multiplier=1):
    values = {}
    for line in read_text(path).splitlines():
        name, _, tail = line.replace(":", " ", 1).partition(" ")
        if name in keys:
            values[keys[name]] = int(tail.split()[0]) * multiplier
    return values


def system_metrics(seconds):
    started = time.monotonic()
    t0 = cpu_ticks() if seconds else None
    load = float(read_text("/proc/loadavg", 256).split()[0])
    cpus = os.sysconf("SC_NPROCESSORS_ONLN")
    values = {
        "logical_cpus": cpus, "online_load_1_milli": round(load * 1000 / cpus),
        "uptime_seconds": int(float(read_text("/proc/uptime", 128).split()[0])),
    }
    values.update(key_values("/proc/meminfo", {
        "MemTotal": "memory_total_bytes", "MemAvailable": "memory_available_bytes",
        "SwapTotal": "swap_total_bytes", "SwapFree": "swap_free_bytes",
    }, 1024))
    values.update(key_values("/proc/vmstat", {
        "pswpin": "swap_pages_in", "pswpout": "swap_pages_out", "oom_kill": "oom_kills",
    }))
    issues = []
    for kind in PRESSURE:
        try:
            for line in read_text(f"/proc/pressure/{kind}", 1024).splitlines():
                match = re.match(r"(some|full) avg10=([0-9]+\.[0-9]+) ", line)
                # The kernel exposes a compatibility zero for host-wide CPU full pressure.
                if match and (kind != "cpu" or match[1] != "full"):
                    values[f"{kind}_{match[1]}_pressure_bp"] = round(float(match[2]) * 100)
        except OSError:
            if "unsupported" not in issues:
                issues.append("unsupported")
    window = 0
    if t0 is not None:
        time.sleep(max(0, seconds - (time.monotonic() - started)))
        t1 = cpu_ticks()
        delta = [after - before for before, after in zip(t0, t1)]
        window = round(time.monotonic() - started)
        if sum(delta) > 0 and min(delta) >= 0:
            values["cpu_busy_bp"] = round((sum(delta) - delta[3] - delta[4]) * 10000 / sum(delta))
            values["cpu_iowait_bp"] = round(delta[4] * 10000 / sum(delta))
        else:
            issues.append("counter_reset")
    return [record("system", "system", "partial" if issues else "ok", "kernel",
                   at=now(), window=window, values=values, issues=issues)]


def interface_snapshot(interface):
    base = Path("/sys/class/net") / interface
    values = {"state": read_text(base / "operstate", 32).strip(), "mtu": number(base / "mtu")}
    for direction in ("rx", "tx"):
        for field in ("bytes", "drops", "errors"):
            filename = "dropped" if field == "drops" else field
            values[f"{direction}_{field}"] = number(base / "statistics" / f"{direction}_{filename}")
    try:
        values["carrier"] = bool(number(base / "carrier"))
    except OSError:
        pass
    return values


def interface_metrics(interfaces, seconds):
    rows = []
    start = time.monotonic()
    first = {}
    for alias, name in interfaces.items():
        try:
            first[alias] = interface_snapshot(name)
        except (OSError, ValueError):
            pass
    if seconds and first:
        time.sleep(max(0, seconds - (time.monotonic() - start)))
    for alias, name in interfaces.items():
        window, issues = 0, []
        try:
            values = interface_snapshot(name) if seconds else first[alias]
            if seconds and alias in first:
                elapsed = time.monotonic() - start
                window = round(elapsed)
                for direction in ("rx", "tx"):
                    key = f"{direction}_bytes"
                    delta = values[key] - first[alias][key]
                    if delta >= 0:
                        values[f"{key}_per_second"] = round(delta / elapsed)
                    elif "counter_reset" not in issues:
                        issues.append("counter_reset")
            rows.append(record("interfaces", alias, "partial" if issues else "ok", "kernel",
                               at=now(), window=window, values=values, issues=issues))
        except (OSError, ValueError, KeyError):
            rows.append(record("interfaces", alias, "not_available", "kernel", issues=("missing",)))
    return rows


def disk_metrics(filesystems):
    mounts = local_mounts(filesystems.values(), include_types=True) if filesystems else {}
    rows = []
    for alias, path in filesystems.items():
        try:
            if os.path.realpath(path) != path or path not in mounts:
                raise ValueError("unsupported")
            data = os.statvfs(path)
            values = {
                "total_bytes": data.f_blocks * data.f_frsize, "free_bytes": data.f_bfree * data.f_frsize,
                "available_bytes": data.f_bavail * data.f_frsize,
                "total_inodes": data.f_files or None, "free_inodes": data.f_favail if data.f_files else None,
                "filesystem": mounts[path], "read_only": bool(data.f_flag & os.ST_RDONLY),
            }
            rows.append(record("disk", alias, "ok", "kernel", at=now(), window=0, values=values))
        except (OSError, ValueError):
            rows.append(record("disk", alias, "not_available", "kernel", issues=("missing",)))
    return rows


SYSTEMD = "org.freedesktop.systemd1"


def dbus(*args):
    result = subprocess.run(
        ["/usr/bin/busctl", "--system", "--json=short", "--timeout=1s", *args],
        capture_output=True, timeout=1.5,
    )
    if result.returncode or len(result.stdout) > 1024:
        raise ValueError("dbus")
    return json.loads(result.stdout)["data"]


def service_metrics(services):
    rows = []
    for alias, selected in services.items():
        unit, expected = selected["unit"], selected["active_state"]
        wanted = {"active_state": expected}
        try:
            path = dbus("call", SYSTEMD, "/org/freedesktop/systemd1", f"{SYSTEMD}.Manager",
                        "GetUnit", "s", unit)
            if isinstance(path, list) and len(path) == 1:
                path = path[0]
            if not isinstance(path, str) or not re.fullmatch(r"/org/freedesktop/systemd1/unit/[A-Za-z0-9_]+", path):
                raise ValueError("dbus_path")
            values = {}
            kind = "Service" if unit.endswith(".service") else "Timer"
            properties = [("Unit", "ActiveState", "active_state")]
            if kind == "Service":
                properties.extend([
                    ("Service", "NRestarts", "restart_count"), ("Service", "ExecMainStatus", "exit_status"),
                    ("Service", "MemoryCurrent", "memory_current_bytes"),
                    ("Service", "CPUUsageNSec", "cpu_usage_nsec"), ("Service", "TasksCurrent", "tasks_current"),
                ])
            else:
                properties.extend([
                    ("Timer", "LastTriggerUSec", "last_trigger_at"), ("Timer", "NextElapseUSecRealtime", "next_trigger_at"),
                ])
            for interface, property_name, key in properties:
                try:
                    value = dbus("get-property", SYSTEMD, path, f"{SYSTEMD}.{interface}", property_name)
                    if isinstance(value, list) and len(value) == 1:
                        value = value[0]
                    if isinstance(value, int) and not 0 <= value < 2**63:
                        continue
                    if key.endswith("_at"):
                        from datetime import datetime, timezone
                        if not isinstance(value, int) or not 0 < value < 253402300800000000:
                            continue
                        value = datetime.fromtimestamp(value / 1e6, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    values[key] = value
                except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                    continue
            status = "ok" if len(values) == len(properties) else "partial"
            rows.append(record("services", alias, status, "systemd", at=now(), window=0,
                               values=values, expected=wanted, issues=() if status == "ok" else ("incomplete",)))
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            rows.append(record("services", alias, "not_available", "systemd", expected=wanted, issues=("missing",)))
    return rows
