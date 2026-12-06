"""Opt-in fleet collection and protected scalar exports."""
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

from .collectors import collect, run_worker
from .contracts import (
    ALIAS, MAX_INPUT, SafeParser, decode, encode, fields, load_config, matches, now, protected_file, timestamp, validate,
)
from .debian_apt import archive_freshness
from .fleet_contract import (
    EXPORT_SCHEMAS, MAX_EXPORT_AGE, MAX_EXPORTS, MAX_REPORT, MAX_ROWS, METRICS, NATIVE, SYSTEM_STATES,
    missing_expected_fields, record, report_limit, section, validate_report, values_for,
)
from .mail import atomic_write

EXPORT_ROOT = Path("/run/mocu-sysdata-collector/exports")


def load_options(path):
    uid = path.lstat().st_uid
    if uid not in (0, os.geteuid()):
        raise ValueError("config_owner")
    return options_for(decode(protected_file(path, uid)))


def options_for(options):
    if not isinstance(options, dict):
        raise ValueError("config_type")
    optional_switches = ("legacy_apt_view", "debian_archive_view", "installed_packages", "docker_inventory",
                         "nodesource_inventory", "split_inventory", "docker_all_active", "host_security")
    options = {"monitoring": None, "security_inventory": False, **dict.fromkeys(optional_switches, False), **options}
    fields(options, ("sample_seconds", "system", "interfaces", "services", "exports", "legacy_apt_view",
                     "debian_archive_view", "installed_packages", "docker_inventory", "nodesource_inventory", "split_inventory",
                     "docker_all_active", "monitoring", "security_inventory", "host_security"))
    if any(type(options[key]) is not bool for key in ("system", *optional_switches)) or (
        type(options["sample_seconds"]) is not int
    ) or not (
        0 <= options["sample_seconds"] <= 5
    ):
        raise ValueError("sampling")
    if options["legacy_apt_view"] and options["debian_archive_view"]:
        raise ValueError("multiple_apt_views")
    if options["split_inventory"] and (
        not options["installed_packages"] or not options["debian_archive_view"]
        or options["monitoring"] is None or options["legacy_apt_view"]
    ):
        raise ValueError("split_inventory_policy")
    if type(options["security_inventory"]) is not bool or (
        options["security_inventory"] and not options["split_inventory"]
    ):
        raise ValueError("security_inventory_requires_split")
    if options["host_security"] and not options["security_inventory"]:
        raise ValueError("host_security_requires_security_inventory")
    if options["docker_all_active"] and not options["docker_inventory"]:
        raise ValueError("docker_active_inventory_required")
    if options["monitoring"] is not None:
        from .monitoring import profile_for
        options["monitoring"] = profile_for(options["monitoring"])
        if options["split_inventory"] and any(
            spec["kind"] != "user_export" for spec in options["monitoring"]["cron"].values()
        ):
            raise ValueError("pilot_cron_export_required")
    for key in ("interfaces", "services", "exports"):
        if not isinstance(options[key], dict):
            raise ValueError("mapping")
    for name in ("interfaces", "services"):
        items = options[name]
        if len(items) > MAX_ROWS or any(not matches(alias, ALIAS) for alias in items):
            raise ValueError("aliases")
    for value in options["interfaces"].values():
        if not matches(value, r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}"):
            raise ValueError("interface")
    for value in options["services"].values():
        fields(value, ("unit", "active_state"))
        if not matches(value["unit"], r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,95}\.(service|timer)") or (
            value["active_state"] not in (None, *SYSTEM_STATES["enum"])
        ):
            raise ValueError("unit")
    exposures = 0
    for module, entries in options["exports"].items():
        if module not in METRICS or module in NATIVE or not isinstance(entries, dict) or len(entries) > MAX_ROWS:
            raise ValueError("export_module")
        exposures += len(entries)
        for alias, spec in entries.items():
            if not matches(alias, ALIAS):
                raise ValueError("alias")
            fields(spec, ("uid", "expected"))
            if type(spec["uid"]) is not int or not 0 <= spec["uid"] < 2**32 - 1:
                raise ValueError("uid")
            values_for(module, spec["expected"])
    if exposures > MAX_EXPORTS:
        raise ValueError("export_limit")
    return options


def export_path(module, alias):
    if module not in EXPORT_SCHEMAS or module in NATIVE or not matches(alias, ALIAS):
        raise ValueError("export_name")
    return EXPORT_ROOT / module / (alias + ".json")


def export_record(module, alias, spec, instant):
    expected = spec["expected"]
    try:
        raw = protected_file(export_path(module, alias), spec["uid"], MAX_INPUT)
        observation = decode(raw)
        validate(observation, EXPORT_SCHEMAS[module])
        observed = timestamp(observation["observed_at"])
        historical = ("last_success_at", "last_restore_success_at", "started_at", "finished_at", "scanned_at",
                      "last_scrub_at")
        if any(timestamp(observation["values"][key]) > observed + timedelta(minutes=5)
               for key in historical if observation["values"].get(key) is not None):
            raise ValueError("future_value")
        if observed > instant + timedelta(minutes=5):
            return record(module, alias, "error", "export", expected=expected, issues=("clock",))
        if (instant - observed).total_seconds() >= MAX_EXPORT_AGE:
            status, issues = "stale", ("expired",)
        elif not any(value is not None for value in observation["values"].values()):
            status, issues = "unsupported", ("unsupported",)
        elif missing_expected_fields(observation["values"], expected or {}):
            status, issues = "partial", ("incomplete",)
        else:
            status, issues = "ok", ()
        return record(module, alias, status, "export", at=observation["observed_at"],
                      window=observation["window_seconds"], values=observation["values"],
                      expected=expected, issues=issues)
    except FileNotFoundError:
        return record(module, alias, "not_available", "export", expected=expected, issues=("missing",))
    except (OSError, ValueError, RecursionError):
        return record(module, alias, "error", "export", expected=expected, issues=("bad_export",))


def native_rows(name, options, timeout, aliases):
    if not aliases:
        return []
    worker = "disk_v2" if name == "disk" else name
    try:
        return run_worker(worker, options, timeout)
    except subprocess.TimeoutExpired:
        issue = "deadline"
    except (OSError, ValueError, subprocess.SubprocessError):
        issue = "read_failed"
    return [record(name, alias, "error", "systemd" if name == "services" else "kernel",
                   issues=(issue,)) for alias in aliases]


def apt_records(report, evidence, instant):
    found = evidence.get("indexes", [])
    if not found:
        return [record("apt_indexes", "apt", report["apt"]["status"], "apt", issues=("missing",))]
    try:
        clock = run_worker("clock", None, 2)
        clock = clock[0] if isinstance(clock, list) and len(clock) == 1 else clock
        clock = clock if type(clock) is bool else None
    except (OSError, ValueError, subprocess.SubprocessError):
        clock = None
    rows = []
    apt = report["apt"]
    index_updated = timestamp(apt["index_updated_at"]) if apt["index_updated_at"] is not None else None
    for source in sorted(found, key=lambda source: (source["codename"], source["date"] or "")):
        values = {key: source[key] for key in ("date", "valid_until", "security")}
        values["clock_synchronized"] = clock
        values["unproven_installed_count"] = evidence["unproven_installed_count"]
        status, issues = archive_freshness(values, index_updated, instant)
        # Keep suite names in v1. V2 uses stable limits and archive aliases for all records.
        rows.append(record("apt_indexes", f"archive-{len(rows) + 1:02d}", status, "apt",
                           at=report["collected_at"], values=values, issues=issues))
    if apt["status"] == "partial" or apt["truncated"] or evidence["unproven_installed_count"] != 0 or any(
        row["installed"] is None for row in apt["packages"]
    ):
        rows.append(record("apt_indexes", "coverage", "partial", "apt", at=report["collected_at"],
                           values={"unproven_installed_count": evidence["unproven_installed_count"]},
                           issues=("incomplete",)))
    return rows


def trim(report):
    essential = ("system", "docker_containers", "services", "backups", "disk", "apt_indexes")
    optional = [name for name in reversed(tuple(METRICS)) if name not in essential]
    legacy = (("docker", "services"), ("backup", "jobs"), ("disk", "filesystems"),
              ("kernel", "installed"), ("apt", "packages"))
    candidates = [(report["modules"][name], "records") for name in optional]
    candidates.extend((report["legacy"][name], key) for name, key in legacy)
    candidates.extend((report["modules"][name], "records") for name in essential)
    for group, key in candidates:
        while group[key] and len(encode(report)) > MAX_REPORT:
            group[key].pop()
            if key == "records":
                group["omitted"] += 1
                group["status"] = "truncated"
            else:
                group["truncated"] = True
    if len(encode(report)) > MAX_REPORT:
        raise ValueError("report_budget")


def collect_v2(config, options, sample_state=None, options_identity=None):
    official_only = options.get("debian_archive_view") is True
    inventory_packages = options.get("installed_packages", False)
    profile = options.get("monitoring")
    monitor_policy = profile is not None and options.get("legacy_apt_view") is True
    policy_export = (profile or {}).get("apt_policy")
    collected_generation = None
    if policy_export is not None:
        from .apt_policy_export import dpkg_generation

        try:
            collected_generation = dpkg_generation()
        except (OSError, ValueError):
            pass
    apt_config = config if official_only or options.get("legacy_apt_view") is True else {**config, "apt_codenames": []}
    if options.get("split_inventory"):
        apt_config = {**apt_config, "docker": {}}
    legacy, apt = collect(apt_config, apt_details=True, official_apt_only=official_only,
                          apt_source_matches=inventory_packages or options.get("docker_inventory", False),
                          **({"apt_policy_proofs": True} if policy_export is not None else {}),
                          **({"apt_monitor_policy": True} if monitor_policy else {}),
                          **({"fleet_budget": True} if options.get("split_inventory") else {}))
    instant = timestamp(now())
    report = {key: legacy[key] for key in ("host_id", "report_id", "collected_at", "environment")}
    report.update(schema_version=2, legacy=legacy)
    seconds = options["sample_seconds"]
    configured = config["filesystems"]
    system = native_rows("system", seconds, 9, ["system"] if options["system"] else [])
    interfaces = native_rows("interfaces", {"interfaces": options["interfaces"], "seconds": seconds},
                             9, options["interfaces"])
    if sample_state is not None:
        from .sampling import summarize
        system, interfaces = summarize(sample_state, instant, system, interfaces)
    native = {
        "system": system, "apt_indexes": apt_records(legacy, apt, instant),
        "disk": native_rows("disk", configured, 8, configured), "interfaces": interfaces,
        "services": native_rows("services", options["services"], 18, options["services"]),
    }
    modules = {}
    for name in METRICS:
        rows = native.get(name)
        if rows is None:
            rows = [export_record(name, alias, spec, instant)
                    for alias, spec in options["exports"].get(name, {}).items()]
        modules[name] = section(rows)
    report["modules"] = modules
    if not (inventory_packages or options.get("docker_inventory") or profile is not None):
        trim(report)
    if inventory_packages or options.get("docker_inventory") or profile is not None:
        from .fleet_inventory import collect_inventory
        report["inventory"] = collect_inventory(inventory_packages, options.get("docker_inventory", False),
                                                 apt.get("archive_sources", ()), options.get("nodesource_inventory", False),
                                                 (profile or {}).get("docker_roles", []) if options.get("split_inventory") else None,
                                                 docker_all_active=options.get("docker_all_active", False))
        report.update(schema_version=3, disk_measurement_scope="collector_namespace")
        if profile is not None:
            from .monitoring import collect as monitor
            apt_policy = apt.get("policy_candidates", {
                "status": "not_available" if monitor_policy else "not_configured", "omitted": 0, "candidates": [],
            })
            if policy_export is not None:
                from .apt_policy_export import read_policy

                apt_policy = read_policy(policy_export, legacy["apt"], report["inventory"]["packages"],
                                         apt.get("candidate_proofs", ()), instant,
                                         collected_generation=collected_generation)
            report["monitoring"] = monitor(profile, apt_policy, sample_state, instant, system, interfaces,
                                           options["interfaces"], options_identity)
        if options.get("security_inventory"):
            from .security_exports import read_builds
            from .surface_observer import read_surface

            report["surface"] = read_surface(report["inventory"]["packages"]["entries"], timestamp(now()))
            report["software_builds"], report["running_images"] = read_builds(
                report["inventory"]["docker"]["snapshot"], timestamp(now())
            )
        if options.get("host_security"):
            from .host_security import read_observations
            from .host_security import populate_modules

            report["host_security"] = read_observations(timestamp(now()), legacy["kernel"],
                                                        report["inventory"]["packages"]["entries"])
            populate_modules(report, options, instant)
        if not options.get("split_inventory") and len(encode(report)) > report_limit(3):
            raise ValueError("inventory_report_budget")
    if not options.get("split_inventory"):
        validate_report(report)
    return report


def publish(module, alias, payload):
    """Accept an explicit scalar observation from an isolated producer."""
    fields(payload, ("observed_at", "window_seconds", "values"))
    value = {"schema_version": 2, **payload, "values": values_for(module, payload["values"])}
    validate(value, EXPORT_SCHEMAS[module])
    path = export_path(module, alias)
    mode = path.parent.lstat()
    if mode.st_uid != os.geteuid() or not path.parent.is_dir() or path.parent.is_symlink() or mode.st_mode & 0o022:
        raise ValueError("export_parent")
    atomic_write(path, encode(value), mode=0o640)


def main():
    parser = SafeParser(prog="mocu-fleet")
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("collect", "sample"):
        action = actions.add_parser(name, allow_abbrev=False)
        action.add_argument("--options", type=Path, required=True)
        if name == "collect":
            action.add_argument("--config", type=Path, required=True)
            action.add_argument("--output", type=Path)
            action.add_argument("--force-inventory", action="store_true")
            action.add_argument("--inventory-refresh", type=Path)
            action.add_argument("--transport-user", default="mocu-transport")
        action.add_argument("--state", type=Path, required=name == "sample")
    action = actions.add_parser("publish", allow_abbrev=False)
    action.add_argument("module", choices=tuple(name for name in METRICS if name not in NATIVE))
    action.add_argument("alias")
    args = parser.parse_args()
    try:
        if args.action == "publish":
            raw = sys.stdin.buffer.read(MAX_INPUT + 1)
            if len(raw) > MAX_INPUT:
                raise ValueError("input_limit")
            publish(args.module, args.alias, decode(raw))
        else:
            from .mount_observer import config_identity
            identity = config_identity(args.options)
            options = load_options(args.options.absolute())
            if config_identity(args.options) != identity:
                raise ValueError("options_changed")
            if args.action == "sample":
                from .sampling import save_sample
                save_sample(args.state, options)
                return 0
            report = collect_v2(load_config(args.config.absolute()), options, args.state, identity)
            if args.force_inventory and not options["split_inventory"]:
                raise ValueError("force_inventory_requires_split")
            if options["split_inventory"]:
                from .report_delivery import MAX_OPERATIONS_REPORT, bundle_for, read_bundle, refresh_requested
                if args.output is None:
                    raise ValueError("split_inventory_requires_outbox")
                previous = None
                try:
                    outbox = decode(protected_file(args.output.absolute(), os.geteuid(),
                                                   report_limit(3) + MAX_OPERATIONS_REPORT + 128))
                except FileNotFoundError:
                    pass
                else:
                    if "operations" in outbox:
                        _, previous = read_bundle(outbox)
                force = args.force_inventory or refresh_requested(args.inventory_refresh, args.transport_user, previous)
                report = bundle_for(report, previous, force=force)
            payload = encode(report)
            if args.output is None:
                sys.stdout.buffer.write(payload + b"\n")
            else:
                atomic_write(args.output, payload, mode=0o640)
        return 0
    except ValueError as error:
        code = str(error)
        print(code if code in ("report_budget", "inventory_report_budget") else "fleet_operation_failed", file=sys.stderr)
        return 1
    except (OSError, RecursionError, subprocess.SubprocessError):
        print("fleet_operation_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
