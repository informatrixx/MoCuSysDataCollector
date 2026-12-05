"""Optional scalar producers for known kernel interfaces and approved connectivity checks."""
import math
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

from .contracts import ALIAS, SafeParser, decode, fields, matches, now, protected_file
from .fleet import publish

CGROUP = Path("/sys/fs/cgroup/system.slice")
HWMON = Path("/sys/class/hwmon")
SYSFS_DEVICES = Path("/sys/devices")
BLOCK = Path("/sys/block")
NET_PROFILE = Path("/etc/mocu-sysdata-collector/network-checks.json")


def cgroup_value(path):
    value = protected_file(path, 0, 16384).decode("ascii").strip()
    if value == "max":
        return None
    if not matches(value, r"[0-9]{1,19}") or int(value) >= 2**63:
        raise ValueError("counter")
    return int(value)


def keyed_cgroup(path, keys):
    result = {}
    raw = protected_file(path, 0, 8192).decode("ascii")
    for line in raw.splitlines():
        key, separator, value = line.partition(" ")
        if separator and key in keys and matches(value, r"[0-9]{1,19}") and int(value) < 2**63:
            result[keys[key]] = int(value)
    return result


def docker_resources(container_id):
    """Measure dedicated cgroup v2 scalar files without opening the Docker API."""
    if not matches(container_id, r"[a-f0-9]{64}"):
        raise ValueError("container_id")
    base = CGROUP / f"docker-{container_id}.scope"
    values = {}
    for filename, key in (
        ("memory.current", "memory_bytes"), ("memory.max", "memory_limit_bytes"),
        ("pids.current", "pids"), ("pids.max", "pid_limit"),
    ):
        try:
            values[key] = cgroup_value(base / filename)
            if filename.endswith(".max"):
                values["memory_limited" if key == "memory_limit_bytes" else "pids_limited"] = values[key] is not None
        except (OSError, ValueError):
            continue
    for filename, keys in (
        ("cpu.stat", {"usage_usec": "cpu_usage_nsec", "throttled_usec": "throttled_nsec"}),
        ("memory.events.local", {"oom_kill": "oom_kills"}),
    ):
        try:
            counters = keyed_cgroup(base / filename, keys)
            for key, value in counters.items():
                values[key] = value * 1000 if key.endswith("_nsec") else value
        except (OSError, ValueError):
            continue
    try:
        cap, period = protected_file(base / "cpu.max", 0, 128).decode("ascii").split()
        if matches(period, r"[0-9]{1,9}"):
            values["cpu_period_us"] = int(period)
        if matches(cap, r"[0-9]{1,9}"):
            values["cpu_quota_us"] = int(cap)
    except (OSError, ValueError):
        pass
    return {key: value for key, value in values.items() if not isinstance(value, int) or value < 2**63}


def kernel_hardware(sensor=None, temperature_channel=None, raid=None):
    """Use only the selected temp input and md degraded counter, with no identity files."""
    values = {}
    if sensor is not None:
        if not matches(sensor, r"hwmon[0-9]{1,3}") or not matches(temperature_channel, r"temp[0-9]{1,3}"):
            raise ValueError("temperature_input")
        try:
            attribute = temperature_channel + "_input"
            path = (HWMON / sensor / attribute).resolve(strict=True)
            if not path.is_relative_to(SYSFS_DEVICES) or path.name != attribute:
                raise ValueError("sysfs_scope")
            raw = protected_file(path, 0, 128, check_metadata_size=False).decode("ascii").strip()
            if matches(raw, r"-?[0-9]{1,6}") and -50000 <= int(raw) <= 200000:
                values["temperature_millicelsius"] = int(raw)
        except (OSError, ValueError):
            pass
    if raid is not None:
        if not matches(raid, r"md[0-9]{1,6}"):
            raise ValueError("md_device")
        try:
            path = (BLOCK / raid / "md" / "degraded").resolve(strict=True)
            if not path.is_relative_to(Path("/sys/devices/virtual/block")):
                raise ValueError("sysfs_scope")
            values["raid_degraded"] = cgroup_value(path) > 0
        except (OSError, ValueError, TypeError):
            pass
    return values


def network_check(target):
    if not isinstance(target, dict):
        raise ValueError("network_target")
    target = {"mode": "tcp", **target}
    mode = target["mode"]
    if mode in ("route4", "route6", "clock"):
        fields(target, ("mode",))
        return route_clock_check(mode)
    if mode not in ("dns", "tcp"):
        raise ValueError("network_target")
    fields(target, ("mode", "name") if mode == "dns" else ("mode", "name", "port"))
    name, port = target["name"], target.get("port")
    if not matches(name, r"[a-zA-Z0-9][a-zA-Z0-9.\-]{0,252}") or (
        mode == "tcp" and (type(port) is not int or not 1 <= port <= 65535)
    ):
        raise ValueError("network_target")
    started = time.monotonic()
    try:
        addresses = socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)
    except OSError:
        return {"dns_ok": False}
    if mode == "dns":
        return {"dns_ok": bool(addresses), "latency_microseconds": math.ceil((time.monotonic() - started) * 1e6)}
    started = time.monotonic()
    for family, kind, protocol, _, address in addresses[:4]:
        remaining = 2 - (time.monotonic() - started)
        if remaining <= 0:
            break
        try:
            with socket.socket(family, kind, protocol) as connection:
                connection.settimeout(remaining)
                connection.connect(address)
                latency = math.ceil((time.monotonic() - started) * 1e6)
                return {"dns_ok": True, "reachable": True, "latency_microseconds": latency}
        except OSError:
            continue
    return {"dns_ok": True, "reachable": False}


def route_clock_check(mode):
    if mode == "clock":
        from .metrics import dbus

        value = dbus("get-property", "org.freedesktop.timedate1", "/org/freedesktop/timedate1",
                     "org.freedesktop.timedate1", "NTPSynchronized")
        observed = value[0] if isinstance(value, list) and len(value) == 1 else value
        return {"clock_synchronized": observed if type(observed) is bool else None}
    family = "-4" if mode == "route4" else "-6"
    result = subprocess.run(["/usr/bin/ip", "-j", family, "route", "show", "default"],
                            capture_output=True, timeout=2, check=True)
    if len(result.stdout) > 16384:
        raise ValueError("route_output")
    rows = decode(result.stdout)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("route_result")
    return {"default_route": any(
        row.get("dst") == "default" and row.get("type", "unicast") == "unicast"
        and "linkdown" not in row.get("flags", ()) for row in rows
    )}


def main():
    parser = SafeParser(prog="mocu-fleet-sources")
    tasks = parser.add_subparsers(dest="source", required=True)
    for name in ("docker-cgroup", "hardware", "network"):
        action = tasks.add_parser(name)
        action.add_argument("alias")
        if name == "docker-cgroup":
            action.add_argument("container_id")
        elif name == "hardware":
            action.add_argument("--sensor")
            action.add_argument("--temperature-channel")
            action.add_argument("--raid")
    args = parser.parse_args()
    try:
        if not matches(args.alias, ALIAS):
            raise ValueError("alias")
        if args.source == "docker-cgroup":
            module, values = "docker_containers", docker_resources(args.container_id)
        elif args.source == "hardware":
            module, values = "hardware", kernel_hardware(args.sensor, args.temperature_channel, args.raid)
        else:
            module = "network_checks"
            config = decode(protected_file(NET_PROFILE, 0))
            if not isinstance(config, dict) or args.alias not in config:
                raise ValueError("network_alias")
            values = network_check(config[args.alias])
        publish(module, args.alias, {"observed_at": now(), "window_seconds": 0, "values": values})
        return 0
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        print("fleet_source_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
