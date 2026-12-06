"""Refresh approved Debian indices separately from report collection."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from .contracts import SafeParser, encode, load_config, now
from .debian_apt import debian_archive_sources
from .mail import atomic_write


def refresh(codenames, destination):
    if not codenames:
        raise ValueError("archive_scope")
    with TemporaryDirectory(prefix="mocu-fleet-apt-") as directory:
        root = Path(directory)
        (root / "empty").mkdir()
        # Prefer the same signed Debian security archive through one endpoint.
        sources = [line for line in debian_archive_sources(codenames).splitlines()
                   if "https://security.debian.org/" not in line]
        (root / "sources.list").write_text("\n".join(sources) + "\n", encoding="ascii")
        policy = root / "apt.conf"
        policy.write_text(f'Dir::Etc "{root}";\nDir::Etc::parts "empty";\n'
                          'Dir::Etc::main "/dev/null";\nDir::Etc::sourcelist "sources.list";\n'
                          'Dir::Etc::sourceparts "empty";\nDir::Etc::netrc "/dev/null";\n'
                          'Dir::Etc::netrcparts "empty";\nAcquire::Languages "none";\n'
                          'Acquire::Retries "1";\nAcquire::https::Timeout "20";\n'
                          'APT::Get::List-Cleanup "false";\nDir::Cache::pkgcache "";\n'
                          'Dir::Cache::srcpkgcache "";\n', encoding="ascii")
        subprocess.run(["/usr/bin/apt-get", "--error-on=any", "--no-list-cleanup", "update"],
                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "APT_CONFIG": str(policy)},
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=240, check=True)
    atomic_write(destination, encode({"schema_version": 1, "updated_at": now()}), mode=0o640)


def main():
    parser = SafeParser(prog="mocu-fleet-apt-refresh")
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    try:
        from .collectors import read_os

        config = load_config(args.config.absolute())
        spec = config["apt_success"]
        if spec is None or spec["uid"] != 0 or read_os()["id"] != "debian":
            raise ValueError("archive_refresh_scope")
        target = Path(spec["path"])
        if target != Path("/run/mocu-fleet-apt/updated.json"):
            raise ValueError("archive_refresh_target")
        refresh(config["apt_codenames"], target)
        return 0
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        print("approved_apt_refresh_unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
