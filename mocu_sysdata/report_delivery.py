"""Daily observations and periodic complete, privacy-filtered package snapshots."""
from copy import deepcopy
from datetime import timedelta
import pwd
import uuid

from .contracts import decode, encode, fields, matches, protected_file, timestamp, validate
from .fleet_contract import STAMP, enum, nullable, obj, string
from .mail import UUID_PATTERN

SNAPSHOT_AGE = timedelta(days=7)
MAX_OPERATIONS_REPORT = 256 * 1024
DELIVERY = obj(kind=enum("operations", "inventory"),
               inventory_id=nullable(string(UUID_PATTERN, 36)), inventory_at=nullable(STAMP))
EMPTY_PACKAGES = {"status": "not_configured", "observed_at": None, "count": 0, "entries": []}


def kind(report):
    return report.get("delivery", {}).get("kind", "combined")


def validate_delivery(report):
    delivery = report.get("delivery")
    if delivery is None:
        return
    validate(delivery, DELIVERY)
    identifier, at = delivery["inventory_id"], delivery["inventory_at"]
    packages = report["inventory"]["packages"]
    collected = report["collected_at"]
    if kind(report) == "inventory":
        if (identifier, at) != (report["report_id"], collected) or "coverage" not in packages or (
            packages["status"] == "not_available" or abs(
                timestamp(packages["observed_at"]) - timestamp(at)
            ) > timedelta(minutes=5)
        ) or any(key in report for key in ("monitoring", "surface", "running_images", "host_security")) or any(group["records"] or group["omitted"] for group in report["modules"].values()) or (
            report["inventory"]["docker"]["status"] != "not_configured"
            or report["inventory"]["docker"]["snapshot"] is not None
            or report["inventory"]["docker"]["installed_components"]
            or any(report["legacy"][section][name] for section, name in (
                ("apt", "packages"), ("kernel", "installed"), ("docker", "services"), ("backup", "jobs"), ("disk", "filesystems")
            ))
        ):
            raise ValueError("inventory_snapshot")
    elif (identifier is None) != (at is None) or (
        at is not None and not timedelta(0) <= timestamp(collected) - timestamp(at) < SNAPSHOT_AGE
    ) or packages != EMPTY_PACKAGES or "software_builds" in report:
        raise ValueError("inventory_reference")


def stable_projection(packages):
    return {key: packages[key] for key in ("entries", "coverage", "status")}


def inventory_document(report):
    from .fleet_contract import section

    result = deepcopy(report)
    for key in ("monitoring", "surface", "running_images", "host_security"):
        result.pop(key, None)
    result["report_id"] = result["legacy"]["report_id"] = str(uuid.uuid4())
    result["inventory"]["docker"] = {"status": "not_configured", "snapshot": None, "installed_components": []}
    result["modules"] = {name: section() for name in result["modules"]}
    for name, key in (("disk", "filesystems"), ("docker", "services"), ("backup", "jobs")):
        result["legacy"][name] = {"status": "not_configured", "truncated": False, key: []}
    result["legacy"]["apt"].update(status="not_configured", archive_codenames=[], packages=[], truncated=False,
                                    index_updated_at=None, index_evidence_status="not_configured")
    result["legacy"]["kernel"] = {"status": "not_available", "running": None, "installed": [], "truncated": False}
    result["legacy"]["reboot"] = {"status": "not_configured", "marker_present": None}
    result["legacy"]["issues"] = []
    result["delivery"] = {"kind": "inventory", "inventory_id": result["report_id"], "inventory_at": result["collected_at"]}
    return result


def refresh_requested(path, user, snapshot):
    if path is None or snapshot is None:
        return False
    try:
        uid = pwd.getpwnam(user).pw_uid
        feedback = decode(protected_file(path.absolute(), uid, 256))
        fields(feedback, ("snapshot_id",))
        identifier = feedback["snapshot_id"]
        return matches(identifier, UUID_PATTERN) and identifier == snapshot["report_id"]
    except (OSError, ValueError, KeyError, RecursionError):
        return False


def software_projection(report):
    data = report.get("software_builds")
    return None if data is None else {key: data.get(key) for key in ("entries", "omitted", "status", "discovery")}


def bundle_for(report, previous=None, *, force=False):
    from .fleet_contract import validate_report

    candidate = report["inventory"]["packages"]
    snapshot, identifier, at = None, None, None
    if "coverage" in candidate and candidate["status"] != "not_available":
        if previous is not None and all(previous[key] == report[key] for key in ("host_id", "environment")) and (
            timedelta(0) <= timestamp(report["collected_at"]) - timestamp(previous["collected_at"]) < SNAPSHOT_AGE
        ) and stable_projection(candidate) == stable_projection(previous["inventory"]["packages"]) and (
            software_projection(report) == software_projection(previous)
        ) and not force:
            snapshot = previous
        else:
            snapshot = inventory_document(report)
            builds = snapshot.get("software_builds")
            if builds is not None:
                from .inventory_contract import MAX_INVENTORY_REPORT

                if len(encode(snapshot)) > MAX_INVENTORY_REPORT:
                    omitted = builds["omitted"]
                    if "discovery" in builds:
                        omitted = builds["discovery"]["active_count"]
                    elif omitted is not None:
                        omitted += len(builds["entries"])
                    snapshot["software_builds"] = {**builds, "status": "limit", "omitted": omitted, "entries": []}
        identifier, at = snapshot["report_id"], snapshot["collected_at"]
        validate_report(snapshot)
    operations = {**report, "inventory": {**report["inventory"], "packages": EMPTY_PACKAGES},
                  "delivery": {"kind": "operations", "inventory_id": identifier, "inventory_at": at}}
    operations.pop("software_builds", None)
    if "surface" in operations and len(encode(operations)) > MAX_OPERATIONS_REPORT:
        operations["surface"] = {**operations["surface"], "status": "limit", "listeners": []}
    validate_report(operations)
    return {"operations": operations, "snapshot": snapshot}


def read_bundle(value):
    from .contracts import fields
    from .fleet_contract import validate_report

    fields(value, ("operations", "snapshot"))
    operations, snapshot = value["operations"], value["snapshot"]
    validate_report(operations)
    if kind(operations) != "operations":
        raise ValueError("outbox_operations")
    if snapshot is not None:
        validate_report(snapshot)
        if kind(snapshot) != "inventory" or not all(snapshot[key] == operations[key] for key in ("host_id", "environment")):
            raise ValueError("outbox_snapshot")
    reference = operations["delivery"]
    if (reference["inventory_id"], reference["inventory_at"]) != (
        (snapshot["report_id"], snapshot["collected_at"]) if snapshot else (None, None)
    ):
        raise ValueError("outbox_reference")
    return operations, snapshot
