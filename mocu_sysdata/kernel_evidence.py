"""Bind a running Linux build to a locally verified public Debian package."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tarfile
from tempfile import TemporaryFile

from .contracts import ARCH, VERSION, SafeParser, decode, encode, load_config, matches, protected_file, validate
from .debian_apt import index_reader, package_index_entries, signed_release
from .fleet_contract import array, obj, string
from .mail import atomic_write

REGISTRY = Path("/etc/mocu-sysdata-collector/kernel-builds.json")
NOTES = Path("/sys/kernel/notes")
RELEASE = r"[0-9][a-z0-9.+~\-]{0,95}"
BUILD_ID = r"(?:[a-f0-9]{2}){16,64}"
PROOF = obj(release=string(RELEASE, 96), build_id=string(BUILD_ID, 128),
            source_version=string(VERSION, 128))
PROOFS = array(PROOF, 32)
MAX_IMAGE = 192 * 1024 * 1024
MAX_DEB = 256 * 1024 * 1024
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def build_id_from_notes(data):
    offset, ids = 0, []
    while offset + 12 <= len(data):
        names, size, kind = struct.unpack_from("=III", data, offset)
        name_at = offset + 12
        desc = name_at + ((names + 3) & ~3)
        offset = desc + ((size + 3) & ~3)
        if offset > len(data):
            return None
        if kind == 3 and data[name_at:name_at + names] == b"GNU\0" and 16 <= size <= 64:
            ids.append(data[desc:desc + size].hex())
    return ids[0] if offset == len(data) and len(ids) == 1 else None


def running_build_id():
    try:
        with NOTES.open("rb") as stream:
            data = stream.read(4097)
        return build_id_from_notes(data) if len(data) <= 4096 else None
    except OSError:
        return None


def registry():
    try:
        entries = decode(protected_file(REGISTRY, 0, 16384))
    except FileNotFoundError:
        return []
    validate(entries, PROOFS)
    if len({(row["release"], row["build_id"]) for row in entries}) != len(entries):
        raise ValueError("ambiguous_kernel_registry")
    return entries


def lookup(release):
    identity = running_build_id()
    if identity is None:
        return None
    try:
        return next((row for row in registry() if (row["release"], row["build_id"]) == (release, identity)), None)
    except (OSError, ValueError, RecursionError):
        return None


def copy_checked(source, target, maximum):
    digest, size = hashlib.sha256(), 0
    while chunk := source.read(128 * 1024):
        size += len(chunk)
        if size > maximum:
            raise ValueError("kernel_evidence_size")
        digest.update(chunk)
        target.write(chunk)
    target.seek(0)
    return size, digest.hexdigest()


def source_version(record):
    name, _, version = record.get("Source", record["Package"]).partition(" ")
    if name == "linux":
        source = version.removeprefix("(").removesuffix(")") if version else record["Version"]
        return source if matches(source, VERSION) else None
    if re.fullmatch(r"linux-signed-[a-z0-9-]+", name):
        found = [part.strip().removeprefix("linux (= ").removesuffix(")")
                 for part in record.get("Built-Using", "").split(",")
                 if re.fullmatch(r"linux \(= [^ )]+\)", part.strip())]
        if len(found) == 1 and matches(found[0], VERSION):
            return found[0]
    return None


def archive_record(release_file, packages_file, deb_hash, deb_size, allowed):
    import apt_pkg

    release = signed_release(release_file, apt_pkg)
    if release is None or release.get("Codename") not in allowed or release.get("Origin") != "Debian" or (
        release.get("Label") not in ("Debian", "Debian-Security")
    ):
        raise ValueError("kernel_archive_signature")
    signed_indices = {(size, digest) for _, size, digest in package_index_entries(release)}
    with TemporaryFile() as verified, index_reader(packages_file) as child:
        result = copy_checked(child.stdout, verified, max((size for size, _ in signed_indices), default=0))
        if child.wait(timeout=20) or result not in signed_indices:
            raise ValueError("kernel_package_index")
        for row in apt_pkg.TagFile(verified):
            if row.get("SHA256") != deb_hash or row.get("Size") != str(deb_size):
                continue
            package = row.get("Package", "")
            version = source_version(row)
            if package.startswith("linux-image-") and matches(package[12:], RELEASE) and (
                matches(row.get("Architecture"), ARCH) and version
            ):
                return package[12:], version
    raise ValueError("kernel_package_not_attested")


def package_image(deb, release):
    names = {f"boot/vmlinuz-{release}", f"usr/lib/modules/{release}/vmlinuz"}
    descriptor = deb.fileno()
    with subprocess.Popen(["/usr/bin/timeout", "--kill-after=2s", "30s", "/usr/bin/dpkg-deb",
                           "--fsys-tarfile", f"/proc/self/fd/{descriptor}"], pass_fds=(descriptor,),
                          env=ENV, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            with tarfile.open(fileobj=child.stdout, mode="r|") as archive:
                for member in archive:
                    if member.name.removeprefix("./") in names and member.isfile() and member.size <= MAX_IMAGE:
                        with archive.extractfile(member) as image:
                            return image.read(MAX_IMAGE + 1)
        finally:
            if child.poll() is None:
                child.kill()
    raise ValueError("kernel_image_missing")


def image_build_id(image):
    if image.startswith(b"\x7fELF"):
        payload = image
    else:
        # Boot protocol 2.08 exposes the compressed ELF offset and length.
        if len(image) < 0x250 or image[0x202:0x206] != b"HdrS" or struct.unpack_from("<H", image, 0x206)[0] < 0x208:
            raise ValueError("kernel_image_format")
        offset, size = struct.unpack_from("<II", image, 0x248)
        start = ((image[0x1f1] or 4) + 1) * 512 + offset
        if size == 0 or start + size > len(image):
            raise ValueError("kernel_image_payload")
        payload = image[start:start + size]
    formats = ((b"\x28\xb5\x2f\xfd", "zstd"), (b"\xfd7zXZ\x00", "xz"),
               (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"), (b"\x02\x21\x4c\x18", "lz4"),
               (b"\x04\x22\x4d\x18", "lz4"))
    with TemporaryFile() as executable:
        if payload.startswith(b"\x7fELF"):
            executable.write(payload)
        else:
            decoder = next((name for magic, name in formats if payload.startswith(magic)), None)
            if decoder is None:
                raise ValueError("kernel_payload_format")
            # gzip already carries the input size in its own trailer.
            expected = struct.unpack_from("<I", payload, len(payload) - 4)[0]
            if decoder != "gzip":
                payload = payload[:-4]
            with TemporaryFile() as compressed:
                compressed.write(payload)
                compressed.seek(0)
                with subprocess.Popen(["/usr/bin/timeout", "--kill-after=2s", "30s", "/usr/bin/" + decoder,
                                       "-dc"], stdin=compressed, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL, env=ENV) as child:
                    try:
                        size, _ = copy_checked(child.stdout, executable, MAX_IMAGE)
                        if child.wait(timeout=5) or size != expected:
                            raise ValueError("kernel_decompress_failed")
                    finally:
                        if child.poll() is None:
                            child.kill()
        executable.seek(0)
        result = subprocess.run(["/usr/bin/readelf", "-n", f"/proc/self/fd/{executable.fileno()}"],
                                pass_fds=(executable.fileno(),), env=ENV, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=10, check=True)
    ids = re.findall(rb"^\s*Build ID: ([a-f0-9]+)\s*$", result.stdout, re.MULTILINE)
    if len(ids) != 1 or not matches(ids[0].decode("ascii"), BUILD_ID):
        raise ValueError("kernel_build_id")
    return ids[0].decode("ascii")


def register(proof):
    validate(proof, PROOF)
    parent = REGISTRY.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise ValueError("kernel_registry_owner")
    lock = os.open(REGISTRY.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock, "wb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        rows = registry()
        for row in rows:
            if (row["release"], row["build_id"]) == (proof["release"], proof["build_id"]):
                if row != proof:
                    raise ValueError("kernel_build_conflict")
                return
        atomic_write(REGISTRY, encode([*rows[-31:], proof]))


def main():
    parser = SafeParser(prog="mocu-fleet-kernel-evidence")
    for path in ("config", "inrelease", "packages", "deb"):
        parser.add_argument("--" + path, required=True, type=Path)
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise ValueError("kernel_registry_uid")
        allowed = load_config(args.config.absolute())["apt_codenames"]
        with args.deb.open("rb") as source, TemporaryFile() as deb:
            size, digest = copy_checked(source, deb, MAX_DEB)
            release, version = archive_record(args.inrelease, args.packages, digest, size, allowed)
            build_id = image_build_id(package_image(deb, release))
        register({"release": release, "build_id": build_id, "source_version": version})
        print("kernel_build_registered")
        return 0
    except (OSError, KeyError, ValueError, RecursionError, SystemError, ImportError,
            tarfile.TarError, subprocess.SubprocessError):
        print("kernel_build_evidence_unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
