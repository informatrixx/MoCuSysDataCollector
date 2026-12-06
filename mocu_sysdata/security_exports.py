"""Join protected runtime image bindings against a locally approved public catalog."""
from datetime import timedelta
from pathlib import Path

from .contracts import decode, encode, protected_file, timestamp, validate
from .surface_contract import BUILD, RUNTIME_BUILD
from .fleet_contract import STAMP, array, enum, obj

CATALOG = Path("/etc/mocu-sysdata-collector/public-builds.json")
LIVE = Path("/run/mocu-sysdata-collector/security/running-images.json")
LIVE_EXPORT = obj(schema_version=enum(1), observed_at=STAMP, entries=array(RUNTIME_BUILD, 128))
CATALOG_BYTES = 1024 * 1024


def read_builds(docker, instant):
    unavailable = {"status": "unavailable", "observed_at": None, "entries": [], "omitted": 0}
    try:
        approved = decode(protected_file(CATALOG, 0, CATALOG_BYTES))
        validate(approved, array(BUILD, 128))
        observed = decode(protected_file(LIVE, 0, CATALOG_BYTES))
        validate(observed, LIVE_EXPORT)
        age = instant - timestamp(observed["observed_at"])
        if not timedelta(0) <= age < timedelta(minutes=20):
            return unavailable, unavailable
    except (OSError, ValueError, RecursionError):
        return unavailable, unavailable
    bindings = {row["alias"]: row for row in observed["entries"]}
    builds = {(row["digest"], row["arch"]): row for row in approved}
    if len(bindings) != len(observed["entries"]) or len(builds) != len(approved):
        return unavailable, unavailable
    if not docker or instant - timestamp(docker["observed_at"]) > timedelta(minutes=20):
        return unavailable, unavailable
    active = {row["alias"] for row in docker["containers"] if row["state"] == "populated_cgroup"}
    selected = []
    selected_keys = set()
    for alias in sorted(active & bindings.keys()):
        row = bindings[alias]
        key = (row["digest"], row["arch"])
        if key in builds:
            selected.append(row)
            selected_keys.add(key)
    omitted = len(active) - len(selected)
    common = {"status": "partial" if omitted else "observed", "observed_at": observed["observed_at"], "omitted": omitted}
    assets = {**common, "entries": [builds[key] for key in sorted(selected_keys)]}
    if len(encode(assets)) > CATALOG_BYTES:
        assets = {**common, "entries": [], "status": "limit", "omitted": len(selected_keys) + omitted}
    return assets, {**common, "entries": selected}
