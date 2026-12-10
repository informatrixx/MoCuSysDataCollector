"""Read an approved scalar projection of the effective APT policy."""
from datetime import timedelta
import fcntl
import os
import stat
import sys
from pathlib import Path

from .contracts import SafeParser, decode, encode, now, protected_file, timestamp, validate
from .debian_apt import DPKG_STATUS
from .fleet_contract import STAMP, enum, obj
from .mail import atomic_write
from .monitoring_contract import APT_POLICY_EXPORT

MAX_POLICY_BYTES = 192 * 1024
APT_UPDATE = obj(schema_version=enum(1), updated_at=STAMP)


def quiet_apt():
    """Keep native libapt streams hidden through process exit and final flushes."""
    for stream in (sys.stdout, sys.stderr):
        stream.flush()
    diagnostics = os.fdopen(os.dup(2), "wb", buffering=0)
    with open(os.devnull, "wb") as sink:
        for fd in (1, 2):
            os.dup2(sink.fileno(), fd)
    return diagnostics


def dpkg_generation():
    info = DPKG_STATUS.stat(follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
        raise ValueError("dpkg_status_type")
    return {"device": info.st_dev, "inode": info.st_ino, "changed_ns": info.st_ctime_ns, "size": info.st_size}


def read_policy(spec, apt, packages, proofs, instant, *, collected_generation):
    unavailable = {"status": "not_available", "omitted": 0, "candidates": []}
    try:
        observation = decode(protected_file(spec["path"], spec["uid"], MAX_POLICY_BYTES))
        validate(observation, APT_POLICY_EXPORT)
        observed = timestamp(observation["observed_at"])
        updated_at = observation["index_updated_at"]
        installed = packages.get("coverage", {}).get("installed")
        if (collected_generation != observation["generation"] or dpkg_generation() != collected_generation
                or apt["index_evidence_status"] != "ok" or apt["index_updated_at"] != updated_at
                or not timestamp(updated_at) <= observed <= instant + timedelta(minutes=5)
                or instant - observed >= timedelta(hours=36)
                or installed is None or observation["installed_count"] != installed
                or not len(observation["candidates"]) <= observation["evaluated_count"] <= installed
                or observation["omitted"] > installed):
            return unavailable
    except (OSError, ValueError, RecursionError):
        return unavailable

    eligible = {(row["package"], row["arch"], row["installed"])
                for row in packages["entries"] if row["public_origin"] == "debian"}
    trusted = {(name, arch, version, source, revision): (security, set(suites))
               for name, arch, version, source, revision, security, suites in proofs}
    rows, seen = [], set()
    for row in observation["candidates"]:
        key = (row["package"], row["arch"], row["installed"])
        if key in seen:
            return unavailable
        seen.add(key)
        proof = trusted.get((*key[:2], row["candidate"], row["candidate_source"], row["candidate_source_version"]))
        if key in eligible and proof is not None and proof == (row["candidate_security"], set(row["candidate_suites"])):
            rows.append(row)
    suppressed = installed - len(eligible)
    rejected = len(observation["candidates"]) - len(rows)
    omitted = min(installed, max(suppressed, installed - observation["evaluated_count"], observation["omitted"] + rejected))
    return {key: observation[key] for key in ("observed_at", "index_updated_at", "evaluated_count", "installed_count")} | {
        "source": "approved_export", "generation_verified": True,
        "status": "partial" if omitted else "ok", "omitted": omitted,
        "candidates": rows,
    }


def local_policy(config):
    """Measure actual candidates under local APT policy without refreshing or installing."""
    import apt_pkg

    from .contracts import ARCH, PACKAGE, VERSION, matches
    from .debian_apt import candidate_monitor, source_tuple, verify_package_files

    before = dpkg_generation()
    spec = config["apt_success"]
    if spec is None or spec["uid"] != 0:
        raise ValueError("apt_success_required")
    marker = decode(protected_file(spec["path"], spec["uid"], 512))
    validate(marker, APT_UPDATE)
    apt_pkg.init_config()
    apt_pkg.config.set("Dir::Cache::pkgcache", "")
    apt_pkg.config.set("Dir::Cache::srcpkgcache", "")
    apt_pkg.init_system()
    lists = Path(apt_pkg.config.find_dir("Dir::State::lists"))
    lists_before = lists.stat()
    cache = apt_pkg.Cache()
    verified, _ = verify_package_files(apt_pkg, cache, set(config["apt_codenames"]))
    depcache = apt_pkg.DepCache(cache)
    records = apt_pkg.PackageRecords(cache)
    evidence = {}
    project = candidate_monitor(apt_pkg, cache, depcache, verified, evidence)
    public = []
    installed_count = 0
    for package in cache.packages:
        installed = package.current_ver
        if installed is None:
            continue
        installed_count += 1
        if not (matches(package.name, PACKAGE) and matches(installed.arch, ARCH)
                and matches(installed.ver_str, VERSION)):
            continue
        source, _ = source_tuple(records, package.name, installed, verified)
        if not source:
            continue
        candidate = depcache.get_candidate_ver(package)
        if candidate is None or not matches(candidate.ver_str, VERSION) or not verified.keys() >= {
            entry.id for entry, _ in candidate.file_list if not entry.not_source
        } or not source_tuple(records, package.name, candidate, verified)[0]:
            continue
        priority = (package.selected_state != apt_pkg.SELSTATE_HOLD,
                    apt_pkg.version_compare(candidate.ver_str, installed.ver_str) <= 0,
                    source not in ("ffmpeg", "openssh", "docker.io", "samba", "nginx", "openssl"),
                    package.name, installed.arch)
        public.append((priority, package, installed, candidate))
    for _, package, installed, candidate in sorted(public, key=lambda row: row[0]):
        project(package, installed.arch, installed.ver_str, candidate)
    after = lists.stat()
    if dpkg_generation() != before or (after.st_ino, after.st_ctime_ns) != (
        lists_before.st_ino, lists_before.st_ctime_ns
    ) or decode(protected_file(spec["path"], spec["uid"], 512)) != marker:
        raise ValueError("apt_policy_generation")
    candidates = evidence["candidates"]
    result = {"schema_version": 2, "generation": before, "observed_at": now(),
              "index_updated_at": marker["updated_at"], "installed_count": installed_count,
              "evaluated_count": len(public), "omitted": installed_count - len(candidates), "candidates": candidates}
    validate(result, APT_POLICY_EXPORT)
    return result


def main():
    parser = SafeParser(prog="mocu-fleet-apt-evidence")
    parser.add_argument("fact", choices=("generation", "update-succeeded", "effective-policy", "observe-policy"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--config", type=Path)
    args = parser.parse_args()
    diagnostics = None
    observed_output = None
    lock = None
    try:
        if args.fact == "observe-policy":
            diagnostics = quiet_apt()
        if args.fact == "generation" and args.output is None:
            sys.stdout.buffer.write(encode(dpkg_generation()) + b"\n")
            return 0
        if args.fact == "generation" or args.output is None:
            raise ValueError("apt_evidence_output")
        path = args.output.absolute()
        # The approved publisher owns this dedicated protected export directory.
        parent = path.parent.lstat()
        if path.parent.is_symlink() or not path.parent.is_dir() or parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
            raise ValueError("apt_export_parent")
        if args.fact == "update-succeeded":
            value = {"schema_version": 1, "updated_at": now()}
        elif args.fact == "observe-policy":
            from .contracts import load_config

            if os.geteuid() != 0 or args.config is None:
                raise ValueError("apt_policy_producer")
            lock_path = path.with_name(path.name + ".lock")
            lock = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            observed_output = path
            value = local_policy(load_config(args.config.absolute()))
        else:
            raw = sys.stdin.buffer.read(MAX_POLICY_BYTES + 1)
            if len(raw) > MAX_POLICY_BYTES:
                raise ValueError("apt_export_size")
            value = decode(raw)
            validate(value, APT_POLICY_EXPORT)
            if value["generation"] != dpkg_generation():
                raise ValueError("apt_generation_changed")
        atomic_write(path, encode(value), mode=0o640)
        return 0
    except (OSError, ValueError, KeyError, TypeError, RecursionError, SystemError, ImportError):
        if observed_output is not None:
            try:
                # A failed observation cannot substantiate the previous policy.
                observed_output.unlink(missing_ok=True)
            except OSError:
                pass
        if diagnostics is None:
            print("apt_evidence_unavailable", file=sys.stderr)
        else:
            diagnostics.write(b"apt_evidence_unavailable\n")
        return 1
    finally:
        if lock is not None:
            os.close(lock)
        if diagnostics is not None:
            diagnostics.close()


if __name__ == "__main__":
    raise SystemExit(main())
