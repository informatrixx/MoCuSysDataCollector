"""Read-only Debian APT observations bound to signed package lists."""
import hashlib
import os
import re
import subprocess
from contextlib import contextmanager
from tempfile import TemporaryDirectory, TemporaryFile
from datetime import timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from .contracts import ALIAS, ARCH, PACKAGE, VERSION, matches, timestamp

DPKG_STATUS = Path("/var/lib/dpkg/status")
KEYRING = "/usr/share/keyrings/debian-archive-keyring.gpg"
APT_HELPER = "/usr/lib/apt/apt-helper"
MAX_INDEX_BYTES = 256 * 1024 * 1024
MAX_RELEASE_BYTES = 1024 * 1024
KERNEL_PACKAGE = r"linux-image-[0-9][a-z0-9.+~\-]{0,83}"
INDEX_MAX_AGE = timedelta(hours=48)
CLOCK_TOLERANCE = timedelta(minutes=5)
DEBIAN_ARCHIVE = "https://deb.debian.org/debian"
SECURITY_ARCHIVES = ("https://deb.debian.org/debian-security", "https://security.debian.org/debian-security")


def archive_freshness(values, index_updated, instant):
    date = timestamp(values["date"]) if values["date"] is not None else None
    expiry = timestamp(values["valid_until"]) if values["valid_until"] is not None else None
    if values["clock_synchronized"] is not True or date is None or date > instant + CLOCK_TOLERANCE or (
        index_updated is not None and index_updated > instant + CLOCK_TOLERANCE
    ):
        return "partial", ("clock",)
    if (expiry is not None and expiry <= instant) or (
        index_updated is not None and instant - index_updated >= INDEX_MAX_AGE
    ) or (values["security"] and instant - date >= INDEX_MAX_AGE):
        return "stale", ("expired",)
    if index_updated is None or (values["security"] and expiry is None):
        return "partial", ("incomplete",)
    return "ok", ()


def signed_release(path, apt_pkg):
    if not path.is_file() or path.stat().st_size > MAX_RELEASE_BYTES:
        return None
    verified = subprocess.run(
        ["/usr/bin/gpgv", "--homedir", "/nonexistent", "--keyring", KEYRING, "--output", "-", path],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8, check=False,
    )
    if verified.returncode:
        return None
    return apt_pkg.TagSection(verified.stdout.decode("utf-8"))


def package_index_entries(release):
    for line in release.get("SHA256", "").splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        checksum, size, name = parts
        if (
            matches(checksum, r"[a-f0-9]{64}") and matches(size, r"[0-9]{1,9}")
            and matches(name, r"[a-z0-9-]+/binary-[a-z0-9-]+/Packages")
            and int(size) <= MAX_INDEX_BYTES
        ):
            yield name, int(size), checksum


@contextmanager
def index_reader(path):
    # apt-helper initializes libapt before decoding the public index. Pass
    # a closed configuration before that initialization, including on Debian 12.
    with TemporaryFile() as config:
        config.write(b'Dir::Etc::parts "/nonexistent";\nDir::Etc::main "/dev/null";\n')
        config.flush()
        descriptor = config.fileno()
        with subprocess.Popen(
            [APT_HELPER, "cat-file", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "APT_CONFIG": f"/proc/self/fd/{descriptor}"},
            pass_fds=(descriptor,),
        ) as reader:
            try:
                yield reader
            finally:
                if reader.poll() is None:
                    reader.kill()


def matches_index(path, expected_size, expected_hash):
    digest = hashlib.sha256()
    size = 0
    with index_reader(path) as reader:
        while chunk := reader.stdout.read(128 * 1024):
            size += len(chunk)
            if size > expected_size:
                return False
            digest.update(chunk)
        return reader.wait() == 0 and size == expected_size and digest.hexdigest() == expected_hash


def verify_package_files(apt_pkg, cache, allowed):
    source_list = apt_pkg.SourceList()
    source_list.read_main_list()
    lists_dir = Path(apt_pkg.config.find_dir("Dir::State::lists"))
    package_files = {}
    for package_file in cache.file_list:
        if package_file.not_source or package_file.codename not in allowed:
            continue
        path = Path(package_file.filename)
        if path.parent != lists_dir or path.is_symlink():
            continue
        # APT may store an uncompressed index or compress it locally.
        cache_name = re.sub(r"\.(lz4|gz|xz|zst|bz2)$", "", path.name)
        package_files[cache_name] = package_file

    verified = {}
    manifests = {}
    checked = set()
    for source in source_list.list:
        if not matches(source.dist, r"[A-Za-z0-9][A-Za-z0-9.-]{0,63}"):
            continue
        base = f"{source.uri.rstrip('/')}/dists/{source.dist}/"
        prefix = apt_pkg.uri_to_filename(base)
        matching = {name: file for name, file in package_files.items() if name.startswith(prefix)}
        if not matching or prefix in checked:
            continue
        checked.add(prefix)
        release_path = lists_dir / (prefix + "InRelease")
        if release_path.is_symlink():
            continue
        release = signed_release(release_path, apt_pkg)
        if release is None or release.get("Origin") != "Debian":
            continue
        codename = release.get("Codename")
        label = release.get("Label")
        if codename not in allowed or label not in ("Debian", "Debian-Security"):
            continue
        for name, size, checksum in package_index_entries(release):
            file = matching.get(apt_pkg.uri_to_filename(base + name))
            if file is not None and file.codename == codename and matches_index(file.filename, size, checksum):
                verified[file.id] = (codename, label == "Debian-Security")
                manifests[(codename, prefix)] = {
                    "codename": codename, "date": release_time(release.get("Date")),
                    "valid_until": release_time(release.get("Valid-Until")), "security": label == "Debian-Security",
                }
    return verified, list(manifests.values())


def release_time(value):
    try:
        instant = parsedate_to_datetime(value)
        if instant.tzinfo is not None:
            return instant.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, TypeError):
        pass
    return None


def package_rows(packages, candidate_for, verified, hold_state, running_release, newer=None, coverage=None,
                 archive_sources=None, monitor_candidate=None, public_only=False):
    reports, kernels = [], []
    apt_truncated = kernel_truncated = False
    running = None
    newer = newer or (lambda other, current: other != current)

    for package in packages:
        installed = package.current_ver
        if installed is None:
            continue
        candidate = candidate_for(package)
        public_version = installed
        if public_only:
            # Debian's cache may represent the same binary version twice when
            # the installed-status projection omits unrelated dependency data.
            matches_in_archive = [
                version for version in package.version_list
                if version.ver_str == installed.ver_str and version.arch == installed.arch
                and any(file.id in verified for file, _ in version.file_list)
            ]
            public_version = matches_in_archive[0] if len(matches_in_archive) == 1 else None
        sources = {file.id for file, _ in public_version.file_list if not file.not_source} if public_version else set()
        visible_installed = installed.ver_str if sources & verified.keys() and matches(
            installed.ver_str, VERSION
        ) else None
        if coverage is not None and visible_installed is None:
            coverage["unproven_installed_count"] += 1
        name, arch = package.name, package.architecture
        if not matches(name, PACKAGE) or not matches(arch, ARCH):
            continue
        if visible_installed and archive_sources is not None:
            exact = archive_sources(name, public_version)
            if public_only and not exact:
                coverage["unproven_installed_count"] += 1
                continue
        if public_only and visible_installed is None:
            continue

        if visible_installed and matches(name, KERNEL_PACKAGE):
            kernels.append({"package": name, "version": visible_installed, "arch": arch})
            if name == f"linux-image-{running_release}":
                running = running_release

        security = set()
        for version in package.version_list:
            if not newer(version.ver_str, installed.ver_str):
                continue
            if any(verified.get(file.id, (None, False))[1] for file, _ in version.file_list):
                if matches(version.ver_str, VERSION):
                    security.add(version.ver_str)
                else:
                    apt_truncated = True

        visible_candidate = None
        if candidate is not None:
            candidate_files = {file.id for file, _ in candidate.file_list if not file.not_source}
            if candidate_files and candidate_files <= verified.keys():
                if matches(candidate.ver_str, VERSION):
                    visible_candidate = candidate.ver_str
                elif newer(candidate.ver_str, installed.ver_str):
                    apt_truncated = True

        if security or (visible_candidate is not None and newer(visible_candidate, installed.ver_str)):
            if monitor_candidate is not None:
                monitor_candidate(package, installed.arch, visible_installed,
                                  candidate if visible_candidate is not None else None)
            apt_truncated |= len(security) > 12
            reports.append({
                "package": name, "arch": arch, "installed": visible_installed,
                "candidate": visible_candidate, "hold": package.selected_state == hold_state,
                "security_versions": sorted(security)[:12],
            })

    reports.sort(key=lambda row: (not row["security_versions"], row["package"], row["arch"]))
    kernels.sort(key=lambda row: (row["package"], row["arch"]))
    apt_truncated |= len(reports) > 160
    kernel_truncated |= len(kernels) > 32
    return reports[:160], kernels[:32], running, apt_truncated, kernel_truncated


def debian_archive_sources(allowed):
    lines = []
    for codename in sorted(set(allowed)):
        if not matches(codename, ALIAS):
            raise ValueError("archive_codename")
        for uri in SECURITY_ARCHIVES if codename.endswith("-security") else (DEBIAN_ARCHIVE,):
            lines.append(f"deb [signed-by={KEYRING}] {uri} {codename} main contrib non-free non-free-firmware\n")
    return "".join(lines)


@contextmanager
def projected_dpkg_status(directory):
    from .fleet_inventory import read_packages

    before = DPKG_STATUS.stat()
    rows = read_packages(include_selection=True)
    path = Path(directory) / "dpkg-projection"
    with path.open("xb") as output:
        os.fchmod(output.fileno(), 0o600)
        for row in rows:
            output.write((
                f"Package: {row['package']}\nArchitecture: {row['arch']}\n"
                f"Status: {row['selection']} ok installed\nVersion: {row['installed']}\n"
                f"Source: {row['source_package']} ({row['source_version']})\n"
                "Maintainer: unavailable\nDescription: unavailable\n\n"
            ).encode("ascii"))
    installed = {(row["package"], row["arch"]): (row["source_package"], row["source_version"]) for row in rows}
    yield str(path), installed
    after = DPKG_STATUS.stat()
    if (before.st_dev, before.st_ino, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_ctime_ns):
        raise ValueError("dpkg_status_changed")


def read_apt(allowed, *, details=False, official_only=False, source_matches=False, monitor_policy=False, policy_proofs=False):
    evidence = {"indexes": [], "unproven_installed_count": None}
    if not allowed:
        result = {"status": "not_configured", "archive_codenames": [], "packages": [], "truncated": False}, {
            "status": "not_available", "running": None, "installed": [], "truncated": False,
        }
        return (*result, evidence) if details else result
    import apt_pkg

    if official_only:
        # This runs in an isolated worker. Prepare the replacement source
        # directory before libapt initializes and reads any configuration.
        with TemporaryDirectory(prefix="mocu-apt-") as directory, projected_dpkg_status(directory) as projection:
            status_file, installed = projection
            (Path(directory) / "sources.list").write_text(debian_archive_sources(allowed), encoding="ascii")
            for key, value in {
                "Dir::Etc": directory, "Dir::Etc::main": "-", "Dir::Etc::parts": "-",
                "Dir::Etc::sourcelist": "sources.list", "Dir::Etc::sourceparts": "-",
                "Dir::State::status": status_file, "Dir::State::extended_states": directory + "/extended_states",
            }.items():
                apt_pkg.config.set(key, value)
            return read_apt_snapshot(apt_pkg, allowed, evidence, details=details, official_only=True,
                                     source_matches=source_matches, policy_proofs=policy_proofs,
                                     projected=installed)
    return read_apt_snapshot(apt_pkg, allowed, evidence, details=details, official_only=False,
                             source_matches=source_matches, monitor_policy=monitor_policy)


def source_tuple(records, package, version, verified):
    metadata = set()
    for entry in version.file_list:
        if entry[0].id not in verified or not records.lookup(entry):
            continue
        name, revision = records.source_pkg or package, records.source_ver or version.ver_str
        if matches(name, PACKAGE) and matches(revision, VERSION):
            metadata.add((name, revision))
    return next(iter(metadata)) if len(metadata) == 1 else (None, None)


def verified_source_reader(apt_pkg, cache, verified, output, candidate_proofs=None, projected=None):
    records = apt_pkg.PackageRecords(cache)

    def collect(name, installed):
        source, version = source_tuple(records, name, installed, verified)
        if source is not None and matches(installed.arch, ARCH) and (
            projected is None or projected.get((name, installed.arch)) == (source, version)
        ):
            suites = sorted({verified[file.id][0] for file, _ in installed.file_list if file.id in verified})
            if output is not None:
                output.append([name, installed.arch, installed.ver_str, source, version, suites])
            if candidate_proofs is not None:
                for candidate in installed.parent_pkg.version_list:
                    if len(candidate_proofs) >= 4096:
                        break
                    if candidate.arch != installed.arch or not matches(candidate.ver_str, VERSION) or (
                        apt_pkg.version_compare(candidate.ver_str, installed.ver_str) <= 0
                    ):
                        continue
                    source_name, source_version = source_tuple(records, name, candidate, verified)
                    public = [verified[file.id] for file, _ in candidate.file_list if file.id in verified]
                    if public and source_name is not None:
                        candidate_proofs.append([name, candidate.arch, candidate.ver_str, source_name, source_version,
                                                 any(security for _, security in public),
                                                 sorted({suite for suite, _ in public})])
            return True
        return False

    return collect


def candidate_monitor(apt_pkg, cache, depcache, verified, evidence):
    from .monitoring_contract import MAX_APT_ROWS

    records = apt_pkg.PackageRecords(cache)
    evidence.update(status="ok", omitted=0, candidates=[])
    rows = evidence["candidates"]
    simulations = 0

    def collect(package, arch, installed_version, candidate):
        nonlocal simulations
        if installed_version is None or not matches(arch, ARCH) or len(rows) >= MAX_APT_ROWS:
            evidence["omitted"] += 1
            evidence["status"] = "partial"
            return
        held = package.selected_state == apt_pkg.SELSTATE_HOLD
        row = dict(package=package.name, arch=arch, installed=installed_version, candidate=None,
                   candidate_source=None, candidate_source_version=None, candidate_security=None, candidate_suites=[], held=held,
                   priority=None, plan="unknown")
        if candidate is not None:
            name, version = source_tuple(records, package.name, candidate, verified)
            files = [file for file, _ in candidate.file_list if not file.not_source]
            row.update(candidate=candidate.ver_str, candidate_source=name, candidate_source_version=version,
                       candidate_security=any(verified[file.id][1] for file in files),
                       candidate_suites=sorted({verified[file.id][0] for file in files}))
            priority = depcache.policy.get_priority(candidate)
            row["priority"] = priority if -1000000 <= priority <= 1000000 else None
            if name is not None and not held and apt_pkg.version_compare(candidate.ver_str, installed_version) > 0:
                if simulations < 64:
                    simulations += 1
                    try:
                        plan = apt_pkg.DepCache(cache)
                        plan.set_candidate_ver(package, candidate)
                        plan.mark_install(package)
                        selected = plan.get_candidate_ver(package)
                        if plan.broken_count:
                            row["plan"] = "blocked"
                        elif selected is not None and selected.ver_str == candidate.ver_str and (
                            plan.marked_upgrade(package) or plan.marked_install(package)
                        ):
                            row["plan"] = "removals" if plan.del_count else "solvable"
                        elif any(not any(dep.all_targets() for dep in alternatives)
                                 for kind in ("PreDepends", "Depends")
                                 for alternatives in candidate.depends_list.get(kind, ())):
                            # libapt may reset the candidate when it cannot satisfy a dependency.
                            row["plan"] = "blocked"
                    except (SystemError, ValueError):
                        pass
        rows.append(row)

    return collect


def read_apt_snapshot(apt_pkg, allowed, evidence, *, details, official_only, source_matches, monitor_policy=False, policy_proofs=False, projected=None):
    apt_pkg.init_config()
    apt_pkg.config.set("Dir::Cache::pkgcache", "")
    apt_pkg.config.set("Dir::Cache::srcpkgcache", "")
    apt_pkg.init_system()
    lists = Path(apt_pkg.config.find_dir("Dir::State::lists"))
    status_file = Path(apt_pkg.config.find_file("Dir::State::status"))
    lists_before, status_before = lists.stat(), status_file.stat()
    cache = apt_pkg.Cache()
    verified, evidence["indexes"] = verify_package_files(apt_pkg, cache, set(allowed))
    found = sorted({codename for codename, _ in verified.values()})
    if not found:
        result = {"status": "not_available", "archive_codenames": [], "packages": [], "truncated": False}, {
            "status": "not_available", "running": None, "installed": [], "truncated": False,
        }
        return (*result, evidence) if details else result

    # An isolated Debian list cannot establish the candidate of the host's
    # configured APT sources and pinning policy.
    depcache = None if official_only else apt_pkg.DepCache(cache)
    candidate_for = (lambda _: None) if depcache is None else depcache.get_candidate_ver
    with open("/proc/sys/kernel/osrelease", encoding="ascii") as kernel_file:
        running_release = kernel_file.read(128).strip()
    if not matches(running_release, r"[0-9][a-z0-9.+~\-]{0,95}"):
        running_release = None
    evidence["unproven_installed_count"] = 0
    sources = None
    if source_matches or official_only:
        sources = verified_source_reader(
            apt_pkg, cache, verified, evidence.setdefault("archive_sources", []) if source_matches else None,
            evidence.setdefault("candidate_proofs", []) if policy_proofs else None, projected,
        )
    monitor = candidate_monitor(apt_pkg, cache, depcache, verified, evidence.setdefault("policy_candidates", {})) if (
        monitor_policy and depcache is not None
    ) else None
    reports, kernels, running, apt_truncated, kernel_truncated = package_rows(
        cache.packages, candidate_for, verified, apt_pkg.SELSTATE_HOLD, running_release,
        newer=lambda other, current: apt_pkg.version_compare(other, current) > 0, coverage=evidence,
        archive_sources=sources, monitor_candidate=monitor, public_only=official_only,
    )
    for path, before in ((lists, lists_before), (status_file, status_before)):
        after = path.stat()
        if (before.st_ino, before.st_ctime_ns) != (after.st_ino, after.st_ctime_ns):
            raise ValueError("apt_snapshot_changed")
    result = {
        "status": "ok" if not official_only and set(allowed) == set(found) else "partial",
        "archive_codenames": found, "packages": reports, "truncated": apt_truncated,
    }, {
        "status": "ok" if running is not None else "partial" if kernels else "not_available",
        "running": running, "installed": kernels, "truncated": kernel_truncated,
    }
    return (*result, evidence) if details else result
