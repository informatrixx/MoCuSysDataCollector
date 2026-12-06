"""Read selected mount attributes from active systemd Docker cgroups.

Run this producer separately from the unprivileged collector. It never uses the
Docker socket, command line, environment, or any raw mount path or options.
"""
import ctypes
import fcntl
import hashlib
import os
import platform
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

from .contracts import ALIAS, SafeParser, decode, encode, matches, now, protected_file, validate
from .fleet_contract import values_for
from .fleet_inventory import DOCKER_ACTIVE_EXPORT, DOCKER_EXPORT, DOCKER_ROLE_EXPORT
from .fleet_sources import CGROUP, docker_resources
from .inventory_contract import (
    ACTIVE_DOCKER_DISCOVERY, DOCKER_SCOPE, MAX_ACTIVE_DOCKER_EXPORT, MAX_CONTAINERS, MAX_DOCKER_EXPORT, MAX_MOUNTS, MOUNT,
)
from .mail import atomic_write

# Linux mount UAPI, available on the supported recent amd64/arm64 kernels.
STATMOUNT = 457
LISTMOUNT = 458
NS_GET_MNTNS_ID = 0x8008B705
LSMT_ROOT = (1 << 64) - 1
STAT_FIELDS = 0x01 | 0x02 | 0x20  # superblock flags, mount flags/IDs, filesystem type
SAFE_FILESYSTEMS = frozenset(MOUNT["properties"]["filesystem"]["enum"])
SCOPE = re.compile(r"docker-([a-f0-9]{64})\.scope")
PROPAGATION = {1 << 17: "unbindable", 1 << 18: "private", 1 << 19: "slave", 1 << 20: "shared",
               (1 << 19) | (1 << 20): "shared_slave"}


class MountRequest(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_uint32), ("namespace_fd", ctypes.c_uint32), ("mount_id", ctypes.c_uint64),
        ("parameter", ctypes.c_uint64), ("namespace_id", ctypes.c_uint64),
    ]


class MountRecord(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_uint32), ("options_offset", ctypes.c_uint32), ("mask", ctypes.c_uint64),
        ("device_major", ctypes.c_uint32), ("device_minor", ctypes.c_uint32), ("magic", ctypes.c_uint64),
        ("superblock_flags", ctypes.c_uint32), ("type_offset", ctypes.c_uint32),
        ("mount_id", ctypes.c_uint64), ("parent_id", ctypes.c_uint64),
        ("legacy_id", ctypes.c_uint32), ("legacy_parent", ctypes.c_uint32),
        ("attrs", ctypes.c_uint64), ("propagation", ctypes.c_uint64),
        ("rest", ctypes.c_ubyte * 432),
    ]


def syscall(number, *args):
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    result = libc.syscall(ctypes.c_long(number), *args)
    if result < 0:
        raise OSError(ctypes.get_errno(), "mount_syscall")
    return result


def mount_ids(namespace):
    request = MountRequest(ctypes.sizeof(MountRequest), 0, LSMT_ROOT, 0, namespace)
    ids = (ctypes.c_uint64 * (MAX_MOUNTS + 1))()
    count = syscall(LISTMOUNT, ctypes.byref(request), ids, ctypes.c_size_t(len(ids)), ctypes.c_uint(0))
    return sorted(ids[:count])


def mount_entry(namespace, mount_id):
    request = MountRequest(ctypes.sizeof(MountRequest), 0, mount_id, STAT_FIELDS, namespace)
    buffer = ctypes.create_string_buffer(768)
    syscall(STATMOUNT, ctypes.byref(request), buffer, ctypes.c_size_t(len(buffer)), ctypes.c_uint(0))
    info = MountRecord.from_buffer(buffer)
    offset = ctypes.sizeof(MountRecord) + info.type_offset
    if info.mask & STAT_FIELDS != STAT_FIELDS or not offset < info.size <= len(buffer):
        raise ValueError("mount_fields")
    filesystem, separator, _ = buffer.raw[offset:info.size].partition(b"\0")
    if not separator:
        raise ValueError("mount_filesystem")
    value = filesystem.decode("ascii")
    return info.parent_id, {
        "filesystem": value if value in SAFE_FILESYSTEMS else "other",
        "measurement_scope": "container_namespace",
        "read_only": bool((info.attrs | info.superblock_flags) & 1), "nosuid": bool(info.attrs & 2),
        "nodev": bool(info.attrs & 4), "noexec": bool(info.attrs & 8),
        "propagation": PROPAGATION.get(info.propagation, "unknown"),
    }


def mount_tree(namespace, deadline):
    ids = mount_ids(namespace)
    if len(ids) > MAX_MOUNTS:
        return "limit", []
    aliases = {number: f"mount-{index:03d}" for index, number in enumerate(ids, 1)}
    mounts = []
    for number in ids:
        if time.monotonic() >= deadline:
            return "limit", []
        parent, values = mount_entry(namespace, number)
        mounts.append({"alias": aliases[number], "parent_alias": aliases.get(parent) if parent != number else None,
                       **values})
    if ids != mount_ids(namespace):
        return "changed", []
    return "ok", mounts


def container_pids(scope):
    data = protected_file(scope / "cgroup.procs", 0, 16384)
    if any(not match.isdecimal() or not 1 <= int(match) < 2**31 for match in data.decode("ascii").split()):
        raise ValueError("scope_pids")
    return sorted(int(item) for item in data.split())


def container_mounts(scope, pids, deadline):
    if platform.machine() not in ("x86_64", "aarch64"):
        return "unsupported", []
    membership = f"0::/system.slice/{scope.name}".encode("ascii")
    for pid in pids[:8]:
        if time.monotonic() >= deadline:
            return "limit", []
        process = Path("/proc") / str(pid)
        try:
            # The PID must still be a member of the selected cgroup before and
            # after we pin its namespace with a local descriptor.
            with (process / "cgroup").open("rb") as stream:
                if membership not in stream.read(1024).splitlines():
                    continue
            fd = os.open(process / "ns/mnt", os.O_RDONLY | os.O_CLOEXEC)
            try:
                with (process / "cgroup").open("rb") as stream:
                    if membership not in stream.read(1024).splitlines():
                        continue
                buffer = bytearray(8)
                fcntl.ioctl(fd, NS_GET_MNTNS_ID, buffer, True)
                namespace, = struct.unpack("=Q", buffer)
                return mount_tree(namespace, deadline)
            finally:
                os.close(fd)
        except (FileNotFoundError, ProcessLookupError):
            continue
        except (ValueError, OSError):
            return "not_available", []
    return "not_available", []


def approved_roles(path):
    if path is None:
        return None
    roles = decode(protected_file(path, 0, 16384))
    if not isinstance(roles, dict) or not 1 <= len(roles) <= MAX_CONTAINERS or any(
        not matches(alias, ALIAS) or not matches(identifier, r"[a-f0-9]{64}") for alias, identifier in roles.items()
    ) or len(set(roles.values())) != len(roles):
        raise ValueError("docker_roles")
    return roles


class DiscoveryLimit(ValueError):
    pass


def discover(*, active_only=False, deadline=float("inf")):
    roles = {}
    with os.scandir(CGROUP) as scopes:
        for index, scope in enumerate(scopes, start=1):
            if active_only and (index > 4096 or time.monotonic() >= deadline):
                raise DiscoveryLimit("scan_limit")
            match = SCOPE.fullmatch(scope.name)
            if match and scope.is_dir(follow_symlinks=False):
                if active_only:
                    try:
                        events = protected_file(Path(scope.path) / "cgroup.events", 0, 4096).splitlines()
                    except FileNotFoundError:
                        continue
                    if b"populated 0" in events and b"populated 1" not in events:
                        continue
                    if b"populated 1" not in events or b"populated 0" in events:
                        raise ValueError("cgroup_population")
                identifier = match[1]
                alias = "container-" + hashlib.sha256(identifier.encode("ascii")).hexdigest()[:16]
                if alias in roles:
                    raise ValueError("duplicate_container_alias")
                roles[alias] = identifier
                if len(roles) > MAX_CONTAINERS:
                    raise DiscoveryLimit("container_limit")
    return roles


def active_discovery(deadline):
    if not (CGROUP.parent / "cgroup.controllers").is_file() or not CGROUP.is_dir():
        return {}, "unsupported"
    try:
        scopes = discover(active_only=True, deadline=deadline)
        return scopes, "complete" if scopes else "unverified_empty"
    except DiscoveryLimit:
        return {}, "limit"
    except (OSError, ValueError):
        return {}, "error"


def snapshot(roles=None, *, active_only=False):
    approved = roles is not None
    deadline = time.monotonic() + 15
    if active_only:
        identifiers, coverage = active_discovery(deadline)
    else:
        identifiers = roles if approved else discover()
    daemon = subprocess.run(
        ["/usr/bin/systemctl", "is-active", "--quiet", "docker.service"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3,
    )
    containers = []
    for alias, identifier in sorted(identifiers.items()):
        resources = docker_resources(identifier)
        state, mount_status, mounts = "populated_cgroup" if active_only else "unknown", "not_available", []
        scope = CGROUP / f"docker-{identifier}.scope"
        try:
            pids = container_pids(scope)
            if not active_only:
                state = "populated_cgroup" if pids else "empty_cgroup"
            if pids:
                mount_status, mounts = container_mounts(scope, pids, deadline)
        except FileNotFoundError:
            if approved and not resources and not scope.is_dir():
                state = "not_visible"
        except (OSError, ValueError):
            pass
        resource_status = (
            "not_available" if not resources else "partial" if any(
                resources.get(key) is None for key in ("cpu_usage_nsec", "memory_bytes", "pids", "oom_kills")
            ) else "ok"
        )
        containers.append({
            "alias": alias, "state": state, "resource_status": resource_status,
            "resources": values_for("docker_containers", resources), "mount_status": mount_status, "mounts": mounts,
        })
    report = {
        "snapshot_version": 1, "observed_at": now(),
        "daemon_active": True if daemon.returncode == 0 else False if daemon.returncode == 3 else None,
        "discovery": "approved_cgroup_v2" if approved else "systemd_cgroup_v2", "containers": containers,
    }
    if active_only:
        report["discovery"] = ACTIVE_DOCKER_DISCOVERY
        active_count = None
        if coverage == "complete":
            observed, observed_status = active_discovery(deadline)
            if observed_status in ("complete", "unverified_empty"):
                active_count = len(observed)
                if observed != identifiers:
                    coverage = "changed"
                    report["containers"] = [row for row in containers if row["alias"] in observed]
            else:
                coverage = observed_status
        report["coverage"] = {"status": coverage, "active_count": active_count}
        if len(encode(report)) > MAX_ACTIVE_DOCKER_EXPORT:
            # Preserve every resource record when optional mount details exceed the mail budget.
            for row in report["containers"]:
                if row["mounts"]:
                    row.update(mount_status="limit", mounts=[])
            if len(encode(report)) > MAX_ACTIVE_DOCKER_EXPORT:
                report.update(containers=[], coverage={"status": "limit", "active_count": active_count})
    return report


def main():
    parser = SafeParser(prog="mocu-fleet-docker-inventory")
    parser.add_argument("--publish", action="store_true", help="Write the protected runtime export")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--roles", type=Path)
    scope.add_argument("--active", action="store_true")
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise ValueError("snapshot_role")
        roles = approved_roles(args.roles)
        data = snapshot(roles, active_only=args.active)
        validate(data, DOCKER_SCOPE)
        raw = encode(data)
        if len(raw) > MAX_DOCKER_EXPORT:
            raise ValueError("docker_snapshot_budget")
        if args.publish:
            target = DOCKER_ACTIVE_EXPORT if args.active else DOCKER_EXPORT if roles is None else DOCKER_ROLE_EXPORT
            parent = target.parent
            info = parent.lstat()
            if info.st_uid != 0 or parent.is_symlink() or not parent.is_dir() or info.st_mode & 0o022:
                raise ValueError("docker_export_path")
            atomic_write(target, raw, mode=0o640)
        else:
            sys.stdout.buffer.write(raw + b"\n")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError):
        print("docker_inventory_unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
