"""Project explicitly selected Debian crontabs onto schedules."""
import os
import re
import select
import stat
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

from .contracts import ALIAS, SafeParser, decode, encode, fields, matches, now, protected_file, timestamp, validate
from .fleet_contract import MAX_EXPORT_AGE
from .mail import atomic_write
from .monitoring_contract import CRON_EXPORT, MAX_CHECKS, MAX_CRON_EXPRESSION, MAX_CRON_SCHEDULES

SYSTEM = Path("/etc/crontab")
SYSTEM_DIR = Path("/etc/cron.d")
EXPORT_ROOT = Path("/run/mocu-sysdata-collector/cron")
MAX_CRONTAB = 128 * 1024
MAX_EXPORT = 16 * 1024
ASSIGNMENT = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*[ \t]*=")
MACROS = {
    "@reboot": "@reboot", "@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *",
    "@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *",
}
MONTHS = "jan feb mar apr may jun jul aug sep oct nov dec".split()
WEEKDAYS = "sun mon tue wed thu fri sat".split()


def sources_for(value):
    if not isinstance(value, dict) or len(value) > MAX_CHECKS:
        raise ValueError("cron_sources")
    for alias, spec in value.items():
        if not matches(alias, ALIAS) or not isinstance(spec, dict):
            raise ValueError("cron_alias")
        kind = spec.get("kind")
        if kind == "system":
            fields(spec, ("kind",))
        elif kind == "system_file":
            fields(spec, ("kind", "name"))
            if not matches(spec["name"], r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}"):
                raise ValueError("cron_filename")
        elif kind == "user_export":
            fields(spec, ("kind", "uid"))
            if type(spec["uid"]) is not int or not 0 <= spec["uid"] < 2**32 - 1:
                raise ValueError("cron_uid")
        else:
            raise ValueError("cron_source")
    return value


def calendar_field(value, minimum, maximum, names=()):
    if value.lower() in names:
        return str(names.index(value.lower()) + minimum)
    if not matches(value, r"[0-9*,/\-]{1,128}"):
        raise ValueError("cron_field")
    parts = []
    for item in value.split(","):
        base, slash, step = item.partition("/")
        if slash and (not matches(step, r"[0-9]{1,3}") or int(step) == 0):
            raise ValueError("cron_step")
        if base == "*":
            parts.append(base + (f"/{int(step)}" if slash else ""))
            continue
        bounds = base.split("-")
        if len(bounds) > 2 or (slash and len(bounds) == 1) or not all(
            matches(bound, r"[0-9]{1,2}") and minimum <= int(bound) <= maximum for bound in bounds
        ):
            raise ValueError("cron_range")
        if len(bounds) == 2 and int(bounds[0]) > int(bounds[1]):
            raise ValueError("cron_range")
        parts.append("-".join(str(int(bound)) for bound in bounds) + (f"/{int(step)}" if slash else ""))
    return ",".join(parts)


def calendar(parts):
    if len(parts) != 5:
        raise ValueError("cron_fields")
    result = " ".join(
        calendar_field(value, minimum, maximum, names)
        for value, (minimum, maximum, names) in zip(parts, (
            (0, 59, ()), (0, 23, ()), (1, 31, ()), (1, 12, MONTHS), (0, 7, WEEKDAYS),
        ))
    )
    if len(result) > MAX_CRON_EXPRESSION:
        raise ValueError("cron_schedule_budget")
    return result


def schedule_for(line, system):
    parts = re.split(rb"[ \t]+", line.rstrip(b" \t\r"), maxsplit=6 if system else 5)
    macro = parts[0].startswith(b"@")
    head = 1 if macro else 5
    if len(parts) < head + (2 if system else 1):
        raise ValueError("cron_job")
    if macro:
        entry = parts[0].decode("ascii")
        if entry not in MACROS:
            raise ValueError("cron_macro")
        return MACROS[entry]
    return calendar([part.decode("ascii") for part in parts[:head]])


def project(raw, *, system):
    if len(raw) > MAX_CRONTAB:
        raise ValueError("cron_bytes")
    lines = raw.split(b"\n")
    tail = lines.pop()
    # Debian cron requires the final cron entry to end in a newline.
    unsupported = int(bool(tail.strip(b" \t\r")))
    omitted = 0
    schedules = []
    for line in lines:
        line = line.lstrip(b" \t")
        if not line.strip(b"\r") or line.startswith(b"#") or ASSIGNMENT.match(line):
            continue
        try:
            schedule = schedule_for(line, system)
        except ValueError:
            unsupported += 1
            continue
        if len(schedules) >= MAX_CRON_SCHEDULES:
            omitted += 1
        else:
            schedules.append(schedule)
    return {"observed_at": now(), "schedules": sorted(schedules), "unsupported": unsupported, "omitted": omitted}


def validate_schedules(row):
    for value in row["schedules"]:
        if value != "@reboot" and value != calendar(value.split(" ")):
            raise ValueError("cron_schedule")


def unavailable(alias, source, status):
    return {"alias": alias, "source": source, "status": status, "observed_at": None, "schedules": [],
            "omitted": 0, "unsupported": 0}


def export_path(alias):
    if not matches(alias, ALIAS):
        raise ValueError("cron_alias")
    return EXPORT_ROOT / alias / "observation.json"


def read_sources(sources):
    instant = timestamp(now())
    results = []
    for alias, spec in sorted(sources.items()):
        kind = spec["kind"]
        try:
            read_state = "read"
            if kind == "user_export":
                observation = decode(protected_file(export_path(alias), spec["uid"], MAX_EXPORT))
                validate(observation, CRON_EXPORT)
                validate_schedules(observation)
                observation.pop("schema_version")
                read_state = observation.pop("read_state")
                if read_state == "unavailable" and any(observation[key] for key in ("schedules", "omitted", "unsupported")):
                    raise ValueError("cron_export_state")
            else:
                path = SYSTEM if kind == "system" else SYSTEM_DIR / spec["name"]
                observation = project(protected_file(path, 0, MAX_CRONTAB), system=True)
            at = timestamp(observation["observed_at"])
            if at > instant + timedelta(minutes=5):
                raise ValueError("cron_timestamp")
            status = "partial" if observation["omitted"] or observation["unsupported"] else "ok"
            if (instant - at).total_seconds() >= MAX_EXPORT_AGE:
                status = "stale"
            elif read_state == "unavailable":
                results.append(unavailable(alias, kind, "not_available"))
                continue
            results.append({"alias": alias, "source": kind, "status": status, **observation})
        except FileNotFoundError:
            results.append(unavailable(alias, kind, "not_available"))
        except (OSError, ValueError, RecursionError):
            results.append(unavailable(alias, kind, "error"))
    return results


def current_crontab():
    command = ["/usr/bin/crontab", "-l"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as proc:
        try:
            deadline = time.monotonic() + 5
            raw = bytearray()
            while len(raw) <= MAX_CRONTAB:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                    raise ValueError("cron_deadline")
                chunk = os.read(proc.stdout.fileno(), min(MAX_CRONTAB + 1 - len(raw), 8192))
                if not chunk:
                    return bytes(raw) if proc.wait(timeout=max(0, deadline - time.monotonic())) == 0 else None
                raw.extend(chunk)
            raise ValueError("cron_bytes")
        finally:
            if proc.poll() is None:
                proc.kill()


def publish_user(alias):
    path = export_path(alias)
    folder = path.parent.lstat()
    if not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.geteuid() or folder.st_mode & 0o022:
        raise ValueError("cron_export_permissions")
    for ancestor in (EXPORT_ROOT, EXPORT_ROOT.parent):
        info = ancestor.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("cron_export_parent")
    raw = current_crontab()
    value = {"schema_version": 1, "read_state": "unavailable" if raw is None else "read",
             **project(raw or b"", system=False)}
    validate(value, CRON_EXPORT)
    atomic_write(path, encode(value), mode=0o640)


def main():
    parser = SafeParser(prog="mocu-fleet-cron")
    parser.add_argument("action", choices=("publish-user",))
    parser.add_argument("alias")
    args = parser.parse_args()
    try:
        publish_user(args.alias)
        return 0
    except (OSError, ValueError, subprocess.SubprocessError):
        print("cron_export_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
