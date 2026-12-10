"""Defensive matching at the receiver. Hosts only publish observations."""
from datetime import timedelta
from functools import cmp_to_key
import os
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import quote
from urllib.request import build_opener
from zipfile import BadZipFile, ZipFile

from . import debian_tracker
from .contracts import decode, encode, fields, matches, protected_file, timestamp
from .mail import atomic_write

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
OSV_URL = "https://storage.googleapis.com/osv-vulnerabilities/{}/all.zip"
OSV_FEEDS = {"npm": "npm", "PyPI": "PyPI", "Go": "Go", "crates.io": "crates.io", "Maven": "Maven", "Debian": "Debian"}
ADVISORY = r"[A-Za-z0-9][A-Za-z0-9:_.-]{2,91}"
FEED_AGE = timedelta(hours=48)
MAX_PROJECTION = 8 * 1024 * 1024
PROJECTION_VERSION = 1


def response(url):
    return build_opener(debian_tracker.NoRedirect()).open(url, timeout=15)


def public_image_components(reports):
    requested = {}
    for report in reports:
        if report.get("inventory_reference_status") != "available":
            continue
        images = {(row["digest"], row["arch"]) for row in report.get("running_images", {}).get("entries", [])}
        for build in report.get("software_builds", {}).get("entries", []):
            if (build["digest"], build["arch"]) in images:
                for component in build["components"]:
                    requested.setdefault(component["ecosystem"], set()).add((component["name"], component["version"]))
    return requested


def project_osv(archive, ecosystem, requested):
    def version_key(version):
        return version.removeprefix("v") if ecosystem == "Go" else version

    by_name = {}
    for name, version in requested:
        by_name.setdefault(name, set()).add(version)
    matches_found, unresolved = set(), set()
    sizes = 0
    with ZipFile(archive) as source:
        for member in source.infolist():
            if member.is_dir():
                continue
            sizes += member.file_size
            if sizes > 320 * 1024 * 1024 or member.file_size > 2 * 1024 * 1024:
                raise ValueError("osv_size")
            with source.open(member) as stream:
                row = decode(stream.read(2 * 1024 * 1024 + 1))
            identifier = row.get("id")
            if row.get("withdrawn"):
                continue
            valid_identifier = matches(identifier, ADVISORY)
            cves = sorted({item for item in row.get("aliases", []) if matches(item, debian_tracker.CVE)})[:16] if valid_identifier else []
            for affected in row.get("affected", []):
                package = affected.get("package", {})
                name = package.get("name")
                # A Debian image needs release-qualified package data. An
                # unqualified SBOM entry cannot reliably identify that suite.
                if ecosystem == "Debian" or package.get("ecosystem") != ecosystem or name not in by_name:
                    continue
                if not valid_identifier:
                    unresolved.update((name, version) for version in by_name[name])
                    continue
                versions = {version_key(version) for version in affected.get("versions", []) if isinstance(version, str)}
                for version in by_name[name]:
                    if version_key(version) in versions:
                        matches_found.add((name, version, identifier, tuple(cves)))
                    elif affected.get("ranges"):
                        unresolved.add((name, version))
                if len(matches_found) > 16000:
                    raise ValueError("osv_projection_budget")
    return {"scope": sorted(requested), "unresolved": sorted(unresolved), "matches": sorted(matches_found)}


def refresh_public(directory, reports, instant):
    """Fixed public catalog URLs only. No package name, version, or host goes in a request."""
    date = debian_tracker.utc_date(instant)
    result = {"schema_version": PROJECTION_VERSION, "observed_at": date, "kev": None, "images": {}}
    try:
        with response(KEV_URL) as stream:
            raw = stream.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise ValueError("kev_size")
        document = decode(raw)
        result["kev"] = sorted({row["cveID"] for row in document["vulnerabilities"]
                                if matches(row.get("cveID"), debian_tracker.CVE)})
    except (OSError, KeyError, TypeError, ValueError):
        pass
    for ecosystem, requested in public_image_components(reports).items():
        if ecosystem not in OSV_FEEDS or ecosystem == "Debian":
            continue
        try:
            with tempfile.TemporaryFile() as archive, response(OSV_URL.format(quote(OSV_FEEDS[ecosystem], safe=""))) as stream:
                received = 0
                while chunk := stream.read(128 * 1024):
                    received += len(chunk)
                    if received > 96 * 1024 * 1024:
                        raise ValueError("osv_download_size")
                    archive.write(chunk)
                archive.seek(0)
                data = project_osv(archive, ecosystem, requested)
            result["images"][ecosystem] = data
            if len(encode(result)) > MAX_PROJECTION:
                del result["images"][ecosystem]
        except (OSError, ValueError, BadZipFile, KeyError, TypeError):
            continue
    atomic_write(directory / "security-sources.json", encode(result))
    return {"kev_available": result["kev"] is not None, "image_ecosystems": sorted(result["images"])}


def load_public(directory, instant):
    try:
        value = decode(protected_file(Path(directory).absolute() / "security-sources.json", os.geteuid(), MAX_PROJECTION))
        fields(value, ("schema_version", "observed_at", "kev", "images"))
        if value["schema_version"] == PROJECTION_VERSION and timedelta(0) <= instant - timestamp(value["observed_at"]) < FEED_AGE:
            return value
    except (OSError, ValueError, RecursionError):
        pass
    return {"observed_at": None, "kev": None, "images": {}}


def image_findings(report, sources):
    builds = {(row["digest"], row["arch"]): row for row in report.get("software_builds", {}).get("entries", [])}
    indices = {}
    for ecosystem, data in sources.items():
        matches_by_package = {}
        for name, version, advisory, cves in data["matches"]:
            matches_by_package.setdefault((name, version), []).append({"advisory": advisory, "cves": cves})
        indices[ecosystem] = (set(map(tuple, data["scope"])), set(map(tuple, data["unresolved"])), matches_by_package)
    for runtime in report.get("running_images", {}).get("entries", []):
        build = builds.get((runtime["digest"], runtime["arch"]))
        withheld = build.get("sbom_omitted") if build is not None else None
        unresolved, findings, omitted = withheld or 0, [], 0
        for item in build["components"] if build else ():
            index = indices.get(item["ecosystem"])
            key = (item["name"], item["version"])
            if index is None or key not in index[0] or key in index[1]:
                unresolved += 1
            if index:
                for finding in index[2].get(key, []):
                    if len(findings) < 128:
                        findings.append({**item, **finding})
                    else:
                        omitted += 1
        yield {**runtime, "sbom_status": ("partial" if withheld else "available") if build and build["components"] else "unavailable",
               "sbom_omitted": withheld,
               "unresolved_components": unresolved, "findings": findings, "omitted_findings": omitted}


def running_kernel_fix(report, tracker):
    evidence = report.get("host_security", {})
    observed = evidence.get("running_kernel_source") if evidence.get("kernel_build_verified") is True else None
    release = debian_tracker.release_of(report)
    unknown = {"status": "unknown", "running_source_version": observed}
    if not observed or tracker is None or "linux" not in tracker["coverage"].get(release, ()):
        return unknown
    try:
        fixes = {tag: version for tag, (status, version, _) in tracker["rules"].get((release, "linux"), {}).items()
                 if status != "undetermined" and version and debian_tracker.compare(observed, version) < 0}
        newest = max(fixes.values(), key=cmp_to_key(debian_tracker.compare)) if fixes else None
    except (OSError, ValueError, SystemError, subprocess.SubprocessError):
        return unknown
    return {"status": "fix_listed" if fixes else "no_newer_fix_listed", "running_source_version": observed,
            "cve_count": len(fixes), "fix_version": newest,
            "examples": sorted(fixes)[:16]}


def configuration_findings(observations):
    if not observations or observations["status"] not in ("ok", "partial"):
        return []
    findings = []
    samba = observations["samba"]
    if samba and samba["guest_writable_shares"]:
        findings.append({"kind": "samba_guest_writable_configured", "count": samba["guest_writable_shares"]})
    if (observations["ssh"] or {}).get("password") is True:
        findings.append({"kind": "ssh_password_login_configured", "scope": "global"})
    for row in observations["services"]:
        if row["executable"] == "replaced":
            findings.append({"kind": "running_executable_replaced", "alias": row["alias"]})
    if observations["firewall_status"] == "observed":
        for row in observations["firewall"]:
            if row["input_policies"] == ["accept"] and row["input_rules"] == 0:
                findings.append({"kind": "local_input_policy_accept_without_rules", "family": row["family"]})
    for port in (observations["docker_publications"] or {}).get("entries", []):
        if port["binding"] == "all":
            findings.append({"kind": "docker_wildcard_publication", **port, "external_reachability": "unknown"})
    return findings


def assess_host(report, tracker, sources, instant, interval):
    if not report:
        return {"report_status": "missing"}
    age = instant - timestamp(report["collected_at"])
    if not timedelta(0) <= age <= timedelta(seconds=interval):
        return {"report_status": "stale", "collected_at": report["collected_at"], "report_id": report["report_id"]}
    from .monitor_assessment import kernel_evidence, package_candidates

    package_result = debian_tracker.evaluate(report, tracker, group_fixes=True)
    groups = package_result.pop("grouped_fixes")
    candidate_states = list(package_candidates(report, groups, instant))
    known_exploited = sources.get("kev")
    for result in package_result["findings"]:
        result["known_exploited"] = None if known_exploited is None else result["cve"] in known_exploited
    by_binary = {}
    for item in package_result["findings"]:
        for key in item["packages"]:
            by_binary.setdefault(key, []).append(item["cve"])
    verified = {(row["package"], row["arch"]): row for row in debian_tracker.inventory_rows(report)}
    surface = report.get("surface") or {"status": "unavailable", "listeners": []}
    listeners = []
    for row in surface["listeners"]:
        owners = []
        for owner in row["owners"]:
            package = verified.get((owner["package"], owner["arch"]))
            ids = by_binary.get(f"{owner['package']}:{owner['arch']}", [])
            owners.append({**owner, "installed_version": package["installed"] if package else None,
                           "package_findings": ids,
                           "affected_runtime": "possible" if package and ids and owner["executable"] == "current_file" else "unknown"})
        listeners.append({**row, "owners": owners, "external_reachability": "unknown"})
    modules = report["modules"]
    kernel = kernel_evidence(report, None)
    observations = report.get("host_security")
    if observations is not None and observations.get("kernel_build_verified") is not True:
        observations = {**observations, "running_kernel_source": None, "kernel_build_verified": False}
    image_evidence = report.get("running_images", {})
    image_discovery = image_evidence.get("discovery")
    image_status = image_evidence.get("status", "unavailable")
    if image_discovery is None and image_status == "observed":
        image_status = "partial" if image_evidence["entries"] else "unavailable"
    return {"report_status": "current", "report_id": report["report_id"], "collected_at": report["collected_at"],
            "catalog_at": sources["observed_at"],
            "inventory_status": report.get("inventory_reference_status", "combined"),
            "package_security": package_result, "surface": {**surface, "listeners": listeners},
            "package_fix_candidates": candidate_states[:128],
            "omitted_package_fix_candidates": max(0, len(candidate_states) - 128),
            "running_kernel_fix": running_kernel_fix(report, tracker),
            "kernel_installed_comparison": {**kernel[1], "newer_compatible_installed": kernel[0]} if kernel else None,
            "host_security": observations,
            "configuration_findings": configuration_findings(observations),
            "firewall": modules["hardening"], "published_ports": modules["ports"],
            "image_evidence": image_status,
            "image_discovery": image_discovery,
            "image_omitted": image_evidence["omitted"] if image_discovery is not None else None,
            "images": list(image_findings(report, sources["images"])),
            "source_status": {name: modules[name]["status"] for name in (
                "apt_indexes", "docker_engine", "docker_containers", "docker_images", "network_checks", "certificates",
                "backups", "storage_categories", "debian_support"
            )}}
