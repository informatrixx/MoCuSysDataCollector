"""Read an approved scalar projection of the effective APT policy."""
from datetime import timedelta
import os
import sys
from pathlib import Path

from .contracts import SafeParser, decode, encode, now, protected_file, timestamp, validate
from .mail import atomic_write
from .monitoring_contract import APT_POLICY_EXPORT

MAX_POLICY_BYTES = 192 * 1024


def read_policy(spec, apt, packages, proofs, instant):
    unavailable = {"status": "not_available", "omitted": 0, "candidates": []}
    try:
        observation = decode(protected_file(spec["path"], spec["uid"], MAX_POLICY_BYTES))
        validate(observation, APT_POLICY_EXPORT)
        observed = timestamp(observation["observed_at"])
        updated_at = observation["index_updated_at"]
        installed = packages.get("coverage", {}).get("installed")
        if (apt["index_evidence_status"] != "ok" or apt["index_updated_at"] != updated_at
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
        "source": "approved_export", "status": "partial" if omitted else "ok", "omitted": omitted,
        "candidates": rows,
    }


def main():
    parser = SafeParser(prog="mocu-fleet-apt-evidence")
    parser.add_argument("fact", choices=("update-succeeded", "effective-policy"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    path = args.output.absolute()
    try:
        # The approved publisher owns this dedicated protected export directory.
        parent = path.parent.lstat()
        if path.parent.is_symlink() or not path.parent.is_dir() or parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
            raise ValueError("apt_export_parent")
        if args.fact == "update-succeeded":
            value = {"schema_version": 1, "updated_at": now()}
        else:
            raw = sys.stdin.buffer.read(MAX_POLICY_BYTES + 1)
            if len(raw) > MAX_POLICY_BYTES:
                raise ValueError("apt_export_size")
            value = decode(raw)
            validate(value, APT_POLICY_EXPORT)
        atomic_write(path, encode(value), mode=0o640)
        return 0
    except (OSError, ValueError, RecursionError):
        print("apt_evidence_unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
