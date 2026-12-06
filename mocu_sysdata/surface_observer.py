"""Query Linux socket diagnostics and project fixed fields before export."""
from collections import defaultdict
import hashlib
import ipaddress
import os
import pwd
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import sys
import time

from .contracts import ARCH, PACKAGE, SafeParser, decode, encode, matches, now, protected_file, timestamp, validate
from .mail import atomic_write
from .surface_contract import MAX_LISTENERS, MAX_SURFACE_BYTES, SURFACE, check_surface

EXPORT = Path("/run/mocu-fleet-surface/surface.json")
PROC = Path("/proc")
HEADER = struct.Struct("=IHHII")
DIAG_REQUEST = 20
CONTAINER_SCOPE = re.compile(rb"(?:^|/)docker-([a-f0-9]{64})\.scope(?:/|$)")
OBSERVATION_AGE = 20 * 60


def alias(prefix, identifier):
    return prefix + hashlib.sha256(identifier).hexdigest()[:16]


def diagnostic(family, protocol):
    unix = family == socket.AF_UNIX
    state_mask = (1 << 10) if protocol != socket.IPPROTO_UDP else (1 << 7)
    # Request no Unix addresses, peers, or ancillary fields.
    request = (struct.pack("=BBH5I", family, 0, 0, state_mask, 0, 0, 0xffffffff, 0xffffffff) if unix else
               struct.pack("=BBBBI", family, protocol, 0, 0, state_mask) + bytes(40) + b"\xff" * 8)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as channel:
        channel.bind((0, 0))
        channel.settimeout(2)
        channel.sendto(HEADER.pack(HEADER.size + len(request), DIAG_REQUEST, 0x301, 1, 0) + request, (0, 0))
        total = 0
        while total <= 1024 * 1024:
            data, _, flags, peer = channel.recvmsg(65536)
            total += len(data)
            if flags & socket.MSG_TRUNC or peer[0] != 0:
                raise ValueError("socket_diag_origin")
            at = 0
            while at + HEADER.size <= len(data):
                size, kind, message_flags, seq, _ = HEADER.unpack_from(data, at)
                if size < HEADER.size or at + size > len(data) or seq != 1 or message_flags & 0x10:
                    raise ValueError("socket_diag_frame")
                body = data[at + HEADER.size:at + size]
                at += (size + 3) & ~3
                if kind == 3:
                    if body and (len(body) < 4 or struct.unpack_from("=i", body)[0]):
                        raise ValueError("socket_diag_incomplete")
                    return
                if kind != DIAG_REQUEST or len(body) < (16 if unix else 72) or body[0] != family:
                    raise ValueError("socket_diag_error")
                if unix:
                    if body[1] in (socket.SOCK_STREAM, socket.SOCK_SEQPACKET) and body[2] == 10:
                        yield struct.unpack_from("=I", body, 4)[0], "unix", "unix", None, "local"
                    continue
                port = struct.unpack_from("!H", body, 4)[0]
                if not port or (protocol == socket.IPPROTO_TCP and body[1] != 10):
                    continue
                addr = ipaddress.ip_address(body[8:12] if family == socket.AF_INET else body[8:24])
                address = addr.ipv4_mapped if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped else addr
                binding = "loopback" if address.is_loopback else "wildcard" if address.is_unspecified else "specific"
                yield (struct.unpack_from("=I", body, 68)[0],
                       "tcp" if protocol == socket.IPPROTO_TCP else "udp",
                       "ipv4" if family == socket.AF_INET else "ipv6", port, binding)
        raise ValueError("socket_diag_budget")


def inode_key(info):
    return info.st_dev, info.st_ino


def owner_package(executable):
    if not executable.startswith(("/usr/", "/bin/", "/sbin/")) or len(executable) > 1024 or any(
        char in executable for char in "\n\r\x00*?["
    ):
        return None, None
    with subprocess.Popen(["/usr/bin/dpkg-query", "--search", "--", executable],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as proc:
        try:
            raw = proc.stdout.read(4097)
            if len(raw) > 4096 or proc.wait(timeout=1):
                return None, None
        finally:
            if proc.poll() is None:
                proc.kill()
    matches_exact = set()
    for line in raw.decode("utf-8").splitlines():
        candidates, sep, path = line.partition(": ")
        if sep and path == executable:
            for candidate in candidates.split(", "):
                pkg, _, arch = candidate.partition(":")
                if matches(pkg, PACKAGE) and (not arch or matches(arch, ARCH)):
                    matches_exact.add((pkg, arch or None))
    return next(iter(matches_exact)) if len(matches_exact) == 1 else (None, None)


def identify(proc, host_root, cache, owner_alias, units):
    container = None
    with (proc / "cgroup").open("rb") as stream:
        memberships = stream.read(4097)
    if len(memberships) > 4096:
        raise ValueError("socket_owner_scope")
    match = CONTAINER_SCOPE.search(memberships)
    components = {component for line in memberships.splitlines() for component in line.split(b"/")}
    matched_units = {unit_alias for unit, unit_alias in units.items() if unit in components}
    if match:
        container = alias("container-", match[1])
    fresh = "unknown"
    package = arch = None
    if container is None and inode_key((proc / "root").stat()) == host_root:
        candidate = os.readlink(proc / "exe")
        path = candidate.removesuffix(" (deleted)")
        try:
            current = inode_key(Path(path).stat()) == inode_key((proc / "exe").stat())
        except FileNotFoundError:
            current = False
        fresh = "current_file" if current and candidate == path else "replaced"
        if path not in cache and len(cache) < 48:
            cache[path] = owner_package(path)
        package, arch = cache.get(path, (None, None))
    return {"alias": owner_alias, "container": container, "executable": fresh, "package": package, "arch": arch,
            "unit": next(iter(matched_units)) if len(matched_units) == 1 else None}


def owners_for(inodes, deadline, units):
    found, cache = defaultdict(list), {}
    root_inode = inode_key(Path("/").stat())
    scanned = 0
    complete = True
    with os.scandir(PROC) as processes:
        for index, entry in enumerate(processes, 1):
            if index > 16384 or time.monotonic() > deadline:
                return found, "partial"
            if not entry.name.isascii() or not entry.name.isdecimal():
                continue
            proc = Path(entry.path)
            matching = set()
            try:
                with os.scandir(proc / "fd") as files:
                    for fd in files:
                        scanned += 1
                        if scanned > 65536 or time.monotonic() > deadline:
                            return found, "partial"
                        try:
                            info = fd.stat()
                        except FileNotFoundError:
                            continue
                        if stat.S_ISSOCK(info.st_mode) and info.st_ino in inodes:
                            matching.add(info.st_ino)
                if not matching:
                    continue
                # The start tick distinguishes reused PIDs; no command name leaves this process.
                with (proc / "stat").open("rb") as stream:
                    start = stream.read(8192).rsplit(b") ", 1)[-1].split()[19]
                identity = alias("service-", entry.name.encode("ascii") + b":" + start)
                owner = identify(proc, root_inode, cache, identity, units)
                for inode in matching:
                    if len(found[inode]) < 5:
                        found[inode].append(owner)
            except (FileNotFoundError, ProcessLookupError, IndexError):
                continue
            except (PermissionError, ValueError, UnicodeError, subprocess.SubprocessError):
                complete = False
    return found, "complete" if complete else "partial"


def forwarding(path):
    try:
        value = Path(path).read_bytes().strip()
        return {b"0": False, b"1": True}.get(value)
    except OSError:
        return None


def observe(units=None):
    observed = {}
    completed = 0
    families = [(family, protocol) for family in (socket.AF_INET, socket.AF_INET6)
                for protocol in (socket.IPPROTO_TCP, socket.IPPROTO_UDP)]
    for family, protocol in [*families, (socket.AF_UNIX, 0)]:
        try:
            for inode, *address in diagnostic(family, protocol):
                observed[(inode, *address)] = None
            completed += 1
        except (OSError, ValueError, struct.error):
            continue
    chosen = sorted(observed)[:MAX_LISTENERS]
    owners, ownership = owners_for({row[0] for row in chosen if row[0]}, time.monotonic() + 8, units or {})
    rows = []
    for inode, protocol, family, port, binding in chosen:
        candidates = owners.get(inode, [])
        rows.append({"alias": alias("socket-", encode([inode, protocol, family, port, binding])),
                     "protocol": protocol, "family": family, "port": port, "binding": binding,
                     "owners": candidates[:4],
                     "ownership": "unavailable" if not candidates else "observed" if len(candidates) == 1 else "ambiguous"})
    report = {"observed_at": now(), "scope": "host_network_namespace",
              "status": "limit" if len(observed) > len(rows) else "complete" if completed == 5 else
                        "partial" if completed else "unavailable",
              "observed_count": len(observed) if completed == 5 else None,
              "ownership_status": ownership if completed else "unavailable", "listeners": rows,
              "ipv4_forwarding": forwarding("/proc/sys/net/ipv4/ip_forward"),
              "ipv6_forwarding": forwarding("/proc/sys/net/ipv6/conf/all/forwarding")}
    validate(report, SURFACE)
    check_surface(report)
    return report


def read_surface(approved, instant):
    try:
        value = decode(protected_file(EXPORT, 0, MAX_SURFACE_BYTES))
        validate(value, SURFACE)
        check_surface(value)
        if not 0 <= (instant - timestamp(value["observed_at"])).total_seconds() <= OBSERVATION_AGE:
            raise ValueError("socket_export_age")
    except (OSError, ValueError, RecursionError):
        return {"observed_at": None, "status": "unavailable", "ownership_status": "unavailable",
                "observed_count": None, "scope": "host_network_namespace",
                "ipv4_forwarding": None, "ipv6_forwarding": None, "listeners": []}
    return project_owners(value, approved)


def project_owners(value, approved):
    arches = defaultdict(set)
    for row in approved:
        arches[row["package"]].add(row["arch"])
    for row in value["listeners"]:
        for owner in row["owners"]:
            valid = arches[owner["package"]]
            if owner["arch"] is None and len(valid) == 1:
                owner["arch"] = next(iter(valid))
            if owner["arch"] not in valid:
                owner.update(package=None, arch=None)
    return value


def prior_public_packages():
    from .report_delivery import read_bundle

    try:
        uid = pwd.getpwnam("mocu-sysdata").pw_uid
        _, snapshot = read_bundle(decode(protected_file(Path("/run/mocu-fleet/report.json"), uid, 3 * 1024 * 1024)))
        return snapshot["inventory"]["packages"]["entries"] if snapshot else []
    except (OSError, ValueError, KeyError, RecursionError):
        return []


def main():
    parser = SafeParser(prog="mocu-fleet-surface")
    parser.add_argument("--options", type=Path, required=True)
    args = parser.parse_args()
    try:
        from .fleet import load_options

        if os.geteuid() != 0:
            raise ValueError("socket_producer_uid")
        profile = load_options(args.options.absolute()).get("monitoring") or {}
        units = {definition["unit"].encode("ascii"): name for name, definition in profile.get("services", {}).items()}
        data = project_owners(observe(units), prior_public_packages())
        if len(encode(data)) > MAX_SURFACE_BYTES:
            data.update(status="limit", listeners=[])
        atomic_write(EXPORT, encode(data), mode=0o640)
        return 0
    except (OSError, ValueError, subprocess.SubprocessError):
        print("surface_unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
