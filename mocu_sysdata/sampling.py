"""Bounded local windows of scalar samples, independent of email cadence."""
import fcntl
import os
from datetime import timedelta

from .contracts import decode, encode, fields, matches, now, protected_file, timestamp, ALIAS
from .fleet import native_rows
from .mail import atomic_write, state_directory

LIMIT = 96
MAX_BYTES = 192 * 1024
WINDOW = timedelta(hours=24)
MAX_GAP = timedelta(minutes=45)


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
        fields(row, ("at", "cpu_bp", "uptime", "interfaces"))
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
    return rows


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
        rows = [*rows, row][-LIMIT:]
        while len(rows) > 1 and len(encode(rows)) > MAX_BYTES:
            rows.pop(0)
        atomic_write(directory / "samples.json", encode(rows))


def summarize(directory, instant, system, interfaces):
    try:
        rows = [row for row in read_samples(directory) if instant - WINDOW <= timestamp(row["at"]) <= instant]
    except (OSError, ValueError, RecursionError):
        rows = []
    instants = [timestamp(row["at"]) for row in rows]
    incomplete = len(rows) < 2 or any(
        later - earlier > MAX_GAP for earlier, later in zip([instant - WINDOW, *instants], [*instants, instant])
    )
    if system and rows:
        row = system[0]
        cpu_samples = [(observed, old["cpu_bp"]) for observed, old in zip(instants, rows)
                       if old["cpu_bp"] is not None]
        counts = [value for _, value in cpu_samples]
        row["values"]["cpu_samples"] = len(counts)
        if len(counts) != len(rows) and "incomplete" not in row["issues"]:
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
