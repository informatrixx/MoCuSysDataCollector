"""Join protected runtime image bindings against a locally approved public catalog."""
from datetime import timedelta
import os
import stat
import sys
from pathlib import Path

from .contracts import SafeParser, decode, encode, protected_file, timestamp, validate
from .inventory_contract import ACTIVE_DOCKER_DISCOVERY, MAX_CONTAINERS
from .mail import atomic_write
from .surface_contract import BUILD, RUNTIME_BUILD
from .fleet_contract import STAMP, array, enum, obj
from .host_security_contract import PUBLICATIONS, SSH_EXPORT
from .host_security import DEPLOYMENT_PORTS, DEPLOYMENT_SSH

CATALOG = Path("/etc/mocu-sysdata-collector/public-builds.json")
LIVE = Path("/run/mocu-sysdata-collector/security/running-images.json")
LIVE_EXPORT = obj(schema_version=enum(1), observed_at=STAMP, entries=array(RUNTIME_BUILD, MAX_CONTAINERS))
CATALOG_BYTES = 1024 * 1024
MAX_EVIDENCE_AGE = timedelta(minutes=20)


def read_builds(docker, instant):
    unavailable = {"status": "unavailable", "observed_at": None, "entries": [], "omitted": None}
    if not docker or not timedelta(0) <= instant - timestamp(docker["observed_at"]) < MAX_EVIDENCE_AGE:
        return unavailable, unavailable
    active = {row["alias"] for row in docker["containers"] if row["state"] == "populated_cgroup"}
    coverage = docker.get("coverage") if docker["discovery"] == ACTIVE_DOCKER_DISCOVERY else None
    discovery = {"mode": docker["discovery"], "observed_count": len(active),
                 **(coverage or {"status": "scoped", "active_count": None})}
    total = discovery["active_count"]
    unavailable.update(discovery=discovery, omitted=total)
    try:
        approved = decode(protected_file(CATALOG, 0, CATALOG_BYTES))
        validate(approved, array(BUILD, MAX_CONTAINERS))
        observed = decode(protected_file(LIVE, 0, CATALOG_BYTES))
        validate(observed, LIVE_EXPORT)
        age = instant - timestamp(observed["observed_at"])
        if not timedelta(0) <= age < MAX_EVIDENCE_AGE:
            return unavailable, unavailable
    except (OSError, ValueError, RecursionError):
        return unavailable, unavailable
    bindings = {row["alias"]: row for row in observed["entries"]}
    builds = {(row["digest"], row["arch"]): row for row in approved}
    if len(bindings) != len(observed["entries"]) or len(builds) != len(approved):
        return unavailable, unavailable
    selected = []
    selected_keys = set()
    for alias in sorted(active & bindings.keys()):
        row = bindings[alias]
        key = (row["digest"], row["arch"])
        if key in builds:
            selected.append(row)
            selected_keys.add(key)
    omitted = None if total is None else total - len(selected)
    if discovery["status"] == "complete":
        status = "partial" if omitted else "observed"
    else:
        status = "partial" if selected else "unavailable"
    common = {"status": status, "observed_at": observed["observed_at"], "omitted": omitted, "discovery": discovery}
    assets = {**common, "entries": [builds[key] for key in sorted(selected_keys)]}
    if len(encode(assets)) > CATALOG_BYTES:
        assets = {**common, "entries": [], "status": "limit", "omitted": total}
    return assets, {**common, "entries": selected}


def main():
    parser = SafeParser(prog="mocu-fleet-image-evidence")
    publishers = {"publish-running": (LIVE, LIVE_EXPORT),
                  "publish-ports": (DEPLOYMENT_PORTS, PUBLICATIONS),
                  "publish-ssh": (DEPLOYMENT_SSH, SSH_EXPORT)}
    parser.add_argument("action", choices=publishers)
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise ValueError("image_publisher_uid")
        target, schema = publishers[args.action]
        parent = target.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
            raise ValueError("image_publisher_directory")
        raw = sys.stdin.buffer.read(CATALOG_BYTES + 1)
        if len(raw) > CATALOG_BYTES:
            raise ValueError("image_export_budget")
        document = decode(raw)
        validate(document, schema)
        entries = document.get("entries", [])
        keys = {row["alias"] if target == LIVE else tuple(row[key] for key in sorted(row)) for row in entries}
        if len(keys) != len(entries):
            raise ValueError("duplicate_image_alias")
        atomic_write(target, encode(document), mode=0o640)
        return 0
    except (OSError, ValueError, RecursionError):
        print("image_export_unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
