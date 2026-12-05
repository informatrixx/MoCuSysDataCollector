"""Publish mount observations tied to the system manager's visible mounts."""
import os
import sys
from datetime import timedelta
from pathlib import Path

from .collectors import mount_entries
from .contracts import SafeParser, decode, encode, fields, protected_file, timestamp, validate
from .fleet_contract import array
from .mail import atomic_write
from .monitoring_contract import MAX_CHECKS, MOUNT

MAX_BYTES = 32768
MAX_AGE = timedelta(minutes=25)


def mount_id(descriptor):
    # fdinfo belongs to the descriptor already opened for the selected mount.
    with open(f"/proc/self/fdinfo/{descriptor}", encoding="ascii") as descriptor_info:
        for line in descriptor_info:
            if line.startswith("mnt_id:\t"):
                return line[8:].strip()
    return None


def config_identity(path):
    info = path.stat()
    return [info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size]


def observe(rows):
    from .monitoring import mounts

    with open("/proc/1/comm", encoding="ascii") as comm:
        if comm.read(32).strip() != "systemd":
            return []
    paths = {spec["path"] for spec in rows.values()} | {"/"}
    host_path = "/proc/1/mountinfo"
    host_before = mount_entries(paths, host_path, flags=True)
    local_before = mount_entries(paths, flags=True)
    if not host_before.get("/") or host_before["/"] != local_before.get("/"):
        return []
    observed = mounts(rows, scope="host")
    host_after = mount_entries(paths, host_path, flags=True)
    local_after = mount_entries(paths, flags=True)
    if host_before.get("/") != host_after.get("/") or local_before.get("/") != local_after.get("/"):
        return []
    # Mount IDs are kernel identities. A private remount gets its own ID.
    result = []
    for row in observed:
        path = rows[row["alias"]]["path"]
        matching = host_before.get(path, [])
        if not matching == local_before.get(path, []) == local_after.get(path, []) == host_after.get(path, []):
            continue
        if row["read_only"] is not None and (len(matching) != 1 or matching[0][3] is not row["read_only"]):
            continue
        result.append(row)
    return result


def read_mount_export(profile, instant, identity):
    try:
        spec = profile["host_mount_export"]
        value = decode(protected_file(spec["path"], spec["uid"], MAX_BYTES))
        fields(value, ("identity", "mounts"))
        if identity is None or value["identity"] != identity:
            return []
        rows = value["mounts"]
        validate(rows, array(MOUNT, MAX_CHECKS))
        aliases = {row["alias"] for row in rows}
        if len(aliases) != len(rows) or aliases - profile["mounts"].keys():
            return []
        return [row for row in rows if row.get("measurement_scope") == "host" and (
            -timedelta(minutes=5) <= instant - timestamp(row["observed_at"]) < MAX_AGE
        )]
    except (OSError, ValueError, RecursionError):
        return []


def main():
    from .fleet import load_options

    parser = SafeParser(prog="mocu-fleet-mount-observer")
    parser.add_argument("--options", type=Path, required=True)
    args = parser.parse_args()
    try:
        identity = config_identity(args.options)
        profile = load_options(args.options.absolute())["monitoring"]
        spec = profile["host_mount_export"] if profile else None
        if spec is None:
            return 0
        if spec["uid"] != os.geteuid():
            raise ValueError("mount_export_owner")
        rows = observe(profile["mounts"]) if profile["mounts"] else []
        if config_identity(args.options) != identity:
            raise ValueError("options_changed")
        validate(rows, array(MOUNT, MAX_CHECKS))
        atomic_write(Path(spec["path"]), encode({"identity": identity, "mounts": rows}), mode=0o640)
        return 0
    except (OSError, ValueError, RecursionError):
        print("mount_observation_unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
