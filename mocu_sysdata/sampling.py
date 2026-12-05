"""Bounded local windows of scalar samples, independent of email cadence."""
import fcntl
import os
from datetime import timedelta
from pathlib import Path

from .contracts import decode, encode, fields, matches, now, protected_file, timestamp, ALIAS
from .fleet import native_rows
from .mail import atomic_write, state_directory
from .metrics import number, read_text
from .monitoring_contract import INTERFACE_COUNTERS, SYSTEM_COUNTERS

LIMIT = 96
MIN_DAILY_SAMPLES = 90
MIN_DAILY_SPAN = 23 * 3600
MAX_BYTES = 192 * 1024
WINDOW = timedelta(hours=24)
MAX_GAP = timedelta(minutes=45)
BOOT_ID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"


def read_samples(directory):
    try:
        raw = protected_file(directory.absolute() / "samples.json", os.geteuid(), MAX_BYTES)
    except FileNotFoundError:
        return []
    rows = decode(raw)
    if not isinstance(rows, list) or len(rows) > LIMIT:
        raise ValueError("sample_limit")
    previous = None
    for row in rows:
        base = ("at", "cpu_bp", "uptime", "interfaces")
        enhanced = ("boot", "system_counters", "interface_counters", "ifindexes")
        if isinstance(row, dict) and "boot" in row:
            fields(row, (*base, *enhanced, "bond_active") if "bond_active" in row else (*base, *enhanced))
        else:
            fields(row, base)
        observed = timestamp(row["at"])
        if previous is not None and observed <= previous:
            raise ValueError("sample_order")
        previous = observed
        if row["cpu_bp"] is not None and (type(row["cpu_bp"]) is not int or not 0 <= row["cpu_bp"] <= 10000):
            raise ValueError("sample_cpu")
        if row["uptime"] is not None and (type(row["uptime"]) is not int or not 0 <= row["uptime"] < 2**63):
            raise ValueError("sample_uptime")
        if not isinstance(row["interfaces"], dict) or len(row["interfaces"]) > 16:
            raise ValueError("sample_interfaces")
        for alias, direction in row["interfaces"].items():
            if not matches(alias, ALIAS) or not isinstance(direction, list) or len(direction) != 2 or any(
                type(value) is not int or not 0 <= value < 2**63 for value in direction
            ):
                raise ValueError("sample_interface")
        if "boot" in row:
            if row["boot"] is not None and not matches(row["boot"], BOOT_ID):
                raise ValueError("sample_boot")
            counters_for(row["system_counters"], SYSTEM_COUNTERS)
            for key in ("interface_counters", "ifindexes"):
                if not isinstance(row[key], dict) or set(row[key]) - row["interfaces"].keys():
                    raise ValueError("sample_interface_subset")
            for counter in row["interface_counters"].values():
                counters_for(counter, INTERFACE_COUNTERS)
            if any(type(idx) is not int or not 1 <= idx < 2**31 for idx in row["ifindexes"].values()):
                raise ValueError("sample_ifindex")
            if "bond_active" in row and (not isinstance(row["bond_active"], dict) or set(row["bond_active"]) -
                row["interfaces"].keys() or any(type(idx) is not int or not 1 <= idx < 2**31
                                               for idx in row["bond_active"].values())):
                raise ValueError("sample_bond")
    return rows


def counters_for(values, keys):
    fields(values, keys)
    if any(value is not None and (type(value) is not int or not 0 <= value < 2**63) for value in values.values()):
        raise ValueError("sample_counter")


def current_boot():
    try:
        value = read_text("/proc/sys/kernel/random/boot_id", 64).strip()
        return value if matches(value, BOOT_ID) else None
    except (OSError, ValueError):
        return None


def interface_indexes(names):
    result = {}
    for alias, name in names.items():
        try:
            idx = number(Path("/sys/class/net") / name / "ifindex")
            if 1 <= idx < 2**31:
                result[alias] = idx
        except (OSError, ValueError):
            continue
    return result


def bonds(names):
    observed = {}
    for alias, name in names.items():
        base = Path("/sys/class/net") / name / "bonding"
        try:
            members = read_text(base / "slaves", 1024).split()
            if len(members) > 64 or not all(matches(member, r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}") for member in members):
                continue
        except (OSError, ValueError):
            continue
        up = active_index = None
        try:
            up = sum(number(Path("/sys/class/net") / member / "carrier") == 1 for member in members)
        except (OSError, ValueError):
            pass
        try:
            active = read_text(base / "active_slave", 64).strip()
            if active in members:
                idx = number(Path("/sys/class/net") / active / "ifindex")
                active_index = idx if 1 <= idx < 2**31 else None
        except (OSError, ValueError):
            pass
        observed[alias] = (len(members), up, active_index)
    return observed


def save_sample(directory, options):
    state_directory(directory)
    descriptor = os.open(directory / ".sample-lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "rb+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        seconds = options["sample_seconds"]
        system = native_rows("system", seconds, 9, ["system"] if options["system"] else [])
        interfaces = native_rows("interfaces", {"interfaces": options["interfaces"], "seconds": 0},
                                 8, options["interfaces"])
        if not system and not interfaces:
            return
        try:
            rows = read_samples(directory)
        except (OSError, ValueError, RecursionError):
            rows = []
        values = system[0]["values"] if system else {}
        observed = now()
        instant = timestamp(observed)
        rows = [row for row in rows if instant - WINDOW <= timestamp(row["at"]) < instant]
        row = {
            "at": observed, "cpu_bp": values.get("cpu_busy_bp"), "uptime": values.get("uptime_seconds"),
            "interfaces": {entry["alias"]: [entry["values"]["rx_bytes"], entry["values"]["tx_bytes"]]
                           for entry in interfaces if entry["status"] == "ok"},
        }
        if options.get("monitoring") is not None:
            ids = interface_indexes(options["interfaces"])
            row.update(
                boot=current_boot(), system_counters={key: values.get(key) for key in SYSTEM_COUNTERS},
                interface_counters={entry["alias"]: {key: entry["values"][key] for key in INTERFACE_COUNTERS}
                                    for entry in interfaces if entry["alias"] in row["interfaces"]},
                ifindexes={alias: idx for alias, idx in ids.items() if alias in row["interfaces"]},
                bond_active={alias: values[2] for alias, values in bonds(options["interfaces"]).items()
                             if alias in row["interfaces"] and values[2] is not None},
            )
        rows = [*rows, row][-LIMIT:]
        while len(rows) > 1 and len(encode(rows)) > MAX_BYTES:
            rows.pop(0)
        atomic_write(directory / "samples.json", encode(rows))


def daily_window(points, instant):
    return len(points) >= MIN_DAILY_SAMPLES and (points[-1] - points[0]).total_seconds() >= MIN_DAILY_SPAN and all(
        timedelta(0) <= end - start <= MAX_GAP
        for start, end in zip([instant - WINDOW, *points], [*points, instant])
    )


def summarize(directory, instant, system, interfaces):
    try:
        rows = [row for row in read_samples(directory) if instant - WINDOW <= timestamp(row["at"]) <= instant]
    except (OSError, ValueError, RecursionError):
        rows = []
    instants = [timestamp(row["at"]) for row in rows]
    incomplete = not daily_window(instants, instant)
    if system and rows:
        row = system[0]
        cpu_samples = [(observed, old["cpu_bp"]) for observed, old in zip(instants, rows)
                       if old["cpu_bp"] is not None]
        counts = [value for _, value in cpu_samples]
        row["values"]["cpu_samples"] = len(counts)
        if not daily_window([observed for observed, _ in cpu_samples], instant) and "incomplete" not in row["issues"]:
            row["issues"].append("incomplete")
        if counts:
            row["values"].update(cpu_min_bp=min(counts), cpu_max_bp=max(counts),
                                 cpu_mean_bp=round(sum(counts) / len(counts)))
            row["window_seconds"] = int((cpu_samples[-1][0] - cpu_samples[0][0]).total_seconds())
        uptimes = [old["uptime"] for old in rows if old["uptime"] is not None]
        if "counter_reset" not in row["issues"] and any(later < earlier for earlier, later in zip(uptimes, uptimes[1:])):
            row["issues"].append("counter_reset")
    for row in interfaces:
        if row["status"] != "ok" or incomplete:
            continue
        series = [old["interfaces"].get(row["alias"]) for old in rows]
        if any(value is None for value in series):
            row["issues"].append("incomplete")
        elif any(b < a for previous, current in zip(series, series[1:]) for a, b in zip(previous, current)):
            row["issues"].append("counter_reset")
    for row in [*system, *interfaces]:
        if incomplete and "incomplete" not in row["issues"]:
            row["issues"].append("incomplete")
        if row["issues"] and row["status"] == "ok":
            row["status"] = "partial"
    return system, interfaces


def counter_window(rows, keys):
    """Use a contiguous, identified series ending in the current snapshot."""
    series = []
    reset = False
    for observed, identity, values in rows:
        if identity is None or any(values.get(key) is None for key in keys):
            series = []
            continue
        if series:
            at, current_id, previous = series[-1]
            if observed <= at or observed - at > MAX_GAP:
                series = []
            elif identity != current_id or any(values[key] < previous[key] for key in keys):
                reset = True
                series = []
        series.append((observed, identity, values))
    available = len(series) >= 2
    return {
        "samples": len(series), "window_seconds": int((series[-1][0] - series[0][0]).total_seconds()) if available else None,
        "counter_reset": True if reset else False if available else None,
        **{f"{key}_delta": series[-1][2][key] - series[0][2][key] if available else None for key in keys},
    }


def clock_segment(rows, boot, current_uptime, instant):
    if current_uptime is None or boot is None:
        return rows, None
    latest, uptime = instant, current_uptime
    for index in range(len(rows) - 1, -1, -1):
        row = rows[index]
        if row["boot"] != boot:
            break
        if row["uptime"] is None:
            continue
        observed = timestamp(row["at"])
        if abs((latest - observed).total_seconds() - (uptime - row["uptime"])) > 120:
            return rows[index + 1:], True
        latest, uptime = observed, row["uptime"]
    return rows, False


def monitoring_windows(directory, instant, system, interfaces, interface_names):
    from .monitoring import observation

    try:
        rows = [row for row in read_samples(directory) if "boot" in row
                and instant - WINDOW <= timestamp(row["at"]) < instant] if directory else []
    except (OSError, ValueError, RecursionError):
        rows = []
    # Reserve one slot for the current snapshot in both reported windows.
    rows = rows[-(LIMIT - 1):]
    boot = current_boot()
    boot_changed = None if not rows or rows[-1]["boot"] is None or boot is None else any(
        row["boot"] is not None and row["boot"] != boot for row in rows
    )
    instant = timestamp(now())
    rows, clock_jump = clock_segment(rows, boot, system[0]["values"]["uptime_seconds"] if system else None, instant)
    cpu = None
    if system:
        series = [(timestamp(row["at"]), row["boot"], row["system_counters"]) for row in rows]
        stats = counter_window([*series, (instant, boot, system[0]["values"])], SYSTEM_COUNTERS)
        span = stats["window_seconds"]
        cpu_points = [timestamp(row["at"]) for row in rows
                      if boot is not None and row["boot"] == boot and row["cpu_bp"] is not None]
        cpu_span = int((cpu_points[-1] - cpu_points[0]).total_seconds()) if len(cpu_points) >= 2 else None
        daily = daily_window(cpu_points, instant) and stats["samples"] >= MIN_DAILY_SAMPLES and (
            span is not None and span >= MIN_DAILY_SPAN and clock_jump is False and boot_changed is False
            and stats["counter_reset"] is False
        )
        cpu = observation("system", "ok" if span is not None else "partial", (), boot_changed=boot_changed,
                          daily_coverage="sufficient" if daily else "insufficient", expected_samples=LIMIT,
                          cpu_samples=len(cpu_points), cpu_window_seconds=cpu_span, clock_discontinuity=clock_jump, **stats)
    device_ids = interface_indexes(interface_names)
    bonding = bonds(interface_names)
    net = []
    for row in interfaces:
        alias, values = row["alias"], row["values"]
        identity = (boot, device_ids[alias]) if boot and alias in device_ids else None
        series = []
        for sample in rows:
            idx = sample["ifindexes"].get(alias)
            device = (sample["boot"], idx) if sample["boot"] and idx else None
            series.append((timestamp(sample["at"]), device, sample["interface_counters"].get(alias, {})))
        stats = counter_window([*series, (instant, identity, values)], INTERFACE_COUNTERS)
        status = "not_available" if row["status"] in ("error", "not_available") else (
            "ok" if stats["window_seconds"] is not None else "partial"
        )
        members, up, active = bonding.get(alias, (None, None, None))
        failover = None
        if identity and active is not None and rows:
            previous = rows[-1]
            old = previous.get("bond_active", {}).get(alias)
            if old is not None and (previous["boot"], previous["ifindexes"].get(alias)) == identity and (
                instant - timestamp(previous["at"]) <= MAX_GAP
            ):
                failover = active != old
        net.append(observation(alias, status, (), carrier=values["carrier"], state=values["state"], mtu=values["mtu"],
                               bond_members=members, bond_members_up=up, bond_failover=failover, **stats))
    return cpu, net
