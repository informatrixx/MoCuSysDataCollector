"""Public NodeSource 20 identities from local signed, bounded APT metadata."""
import hashlib
import os
import subprocess
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from .contracts import ARCH, VERSION, matches, now, protected_file, timestamp
from .debian_apt import MAX_RELEASE_BYTES, index_reader, package_index_entries, release_time

KEY = Path("/usr/share/keyrings/nodesource.gpg")
FINGERPRINT = "6F71F525282841EEDAF851B42F59B5F99B1BE0B4"
LISTS = Path("/var/lib/apt/lists")
PREFIX = "deb.nodesource.com_node_20.x_dists_nodistro_"
MAX_INDEX = 16 * 1024 * 1024


def verified_release(path, directory, apt_pkg):
    key = directory / "vendor.gpg"
    manifest = directory / "InRelease"
    key.write_bytes(protected_file(KEY, 0, MAX_RELEASE_BYTES))
    manifest.write_bytes(protected_file(path, 0, MAX_RELEASE_BYTES))
    environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    listing = subprocess.run(
        ["/usr/bin/gpg", "--no-options", "--homedir", directory, "--batch", "--with-colons",
         "--show-keys", key], capture_output=True, timeout=4, env=environment, check=True,
    ).stdout.decode("ascii", "replace")
    records = [row.split(":") for row in listing.splitlines()]
    primary = [records[i + 1][9] for i, row in enumerate(records[:-1])
               if row[0] == "pub" and records[i + 1][0] == "fpr"]
    if sum(row[0] == "pub" for row in records) != 1 or primary != [FINGERPRINT]:
        raise ValueError("vendor_signer")
    authenticated = directory / "authenticated-release"
    subprocess.run(
        ["/usr/bin/sqv", "--keyring", key, "--cleartext", "--output", authenticated, manifest],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, env=environment, check=True,
    )
    release = apt_pkg.TagSection(authenticated.read_text(encoding="utf-8").rstrip() + "\n\n")
    date = release_time(release.get("Date"))
    expiry = release_time(release.get("Valid-Until"))
    instant = timestamp(now())
    if (release.get("Codename") != "nodistro" or date is None or timestamp(date) > instant + timedelta(minutes=5)
            or (release.get("Valid-Until") is not None and (expiry is None or timestamp(expiry) <= instant))):
        raise ValueError("vendor_release")
    return release


def projected_index(path, size, checksum, architecture, apt_pkg, checked):
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    protected_file(path, 0, MAX_INDEX, read=False)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as source, checked.open("w+b") as output:
        before = os.fstat(source.fileno())
        if before.st_uid != 0 or before.st_mode & 0o022:
            raise ValueError("vendor_index_owner")
        # apt-helper detects compression by the path suffix. The protected
        # APT directory and stable inode check guard against index replacement.
        digest = hashlib.sha256()
        with index_reader(path) as reader:
            while chunk := reader.stdout.read(65536):
                if output.tell() + len(chunk) > size:
                    return []
                digest.update(chunk)
                output.write(chunk)
            current = path.stat(follow_symlinks=False)
            if (reader.wait() or output.tell() != size or digest.hexdigest() != checksum
                    or (before.st_dev, before.st_ino, before.st_ctime_ns) != (
                        current.st_dev, current.st_ino, current.st_ctime_ns
                    )):
                return []
        output.seek(0)
        rows = []
        for record in apt_pkg.TagFile(output):
            if record.get("Package") != "nodejs" or record.get("Architecture") != architecture:
                continue
            binary = record.get("Version")
            if not matches(binary, VERSION):
                continue
            source_metadata = record.get("Source", "nodejs").split()
            if source_metadata == ["nodejs"]:
                source_version = binary
            elif len(source_metadata) == 2 and source_metadata[0] == "nodejs":
                source_version = source_metadata[1].removeprefix("(").removesuffix(")")
            else:
                continue
            if matches(source_version, VERSION):
                rows.append(["nodejs", architecture, binary, "nodejs", source_version])
        return rows


def read_public_packages():
    import apt_pkg

    with TemporaryDirectory(prefix="mocu-node-") as work:
        directory = Path(work)
        manifest = verified_release(LISTS / (PREFIX + "InRelease"), directory, apt_pkg)
        result = []
        for name, size, checksum in package_index_entries(manifest):
            if len(result) > 1024:
                raise ValueError("vendor_projection_budget")
            part, binary, index = name.split("/")
            architecture = binary.removeprefix("binary-")
            if part != "main" or index != "Packages" or not matches(architecture, ARCH) or size > MAX_INDEX:
                continue
            base = LISTS / (PREFIX + name.replace("/", "_"))
            for suffix in ("", ".lz4", ".gz", ".xz", ".zst"):
                path = Path(str(base) + suffix)
                if path.exists():
                    result.extend(projected_index(path, size, checksum, architecture, apt_pkg, directory / "Packages"))
                    break
        return result
