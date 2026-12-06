"""Opt-in expanded fleet inventory. V2 reports retain their original contract."""
from .contracts import ARCH, PACKAGE, VERSION
from .fleet_contract import (
    ALIAS_RULE, BOOL, STAMP, VALUE_SCHEMAS, array, enum, integer, nullable, obj, string,
)

MAX_INVENTORY_REPORT = 2 * 1024 * 1024
MAX_PACKAGES = 20000
MAX_CONTAINERS = 128
MAX_MOUNTS = 512
MAX_DOCKER_EXPORT = 512 * 1024
MAX_ACTIVE_DOCKER_EXPORT = 160 * 1024
ACTIVE_DOCKER_DISCOVERY = "active_systemd_cgroup_v2"
DOCKER_DISCOVERY = enum("systemd_cgroup_v2", "approved_cgroup_v2", ACTIVE_DOCKER_DISCOVERY)
DOCKER_COVERAGE_STATES = ("complete", "changed", "limit", "unsupported", "unverified_empty", "error")
PACKAGE_ROW = obj(
    package=string(PACKAGE, 128),
    arch=string(ARCH, 24),
    installed=string(VERSION, 128),
)
PACKAGE_ROW["properties"].update(
    source_package=string(PACKAGE, 128),
    source_version=string(VERSION, 128),
    archive_source_match=BOOL,
    archive_suites=array(ALIAS_RULE, 16),
    public_origin=enum("debian", "nodesource"),
)
PACKAGES = obj(status=enum("ok", "partial", "not_available", "not_configured"), observed_at=nullable(STAMP),
               count=integer(MAX_PACKAGES), entries=array(PACKAGE_ROW, MAX_PACKAGES))
PUBLIC_POLICY = "public-archives-v1"
PACKAGES["properties"]["coverage"] = obj(policy=enum(PUBLIC_POLICY), installed=nullable(integer(MAX_PACKAGES)),
                                         suppressed=nullable(integer(MAX_PACKAGES)))
MOUNT = obj(
    alias=ALIAS_RULE,
    parent_alias=nullable(ALIAS_RULE),
    filesystem=enum("overlay", "fuse.overlayfs", "tmpfs", "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs",
                    "nfs", "nfs4", "cifs", "smb3", "proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue",
                    "devtmpfs", "securityfs", "ramfs", "hugetlbfs", "fuse", "fuseblk", "other"),
    read_only=BOOL, nosuid=BOOL, nodev=BOOL, noexec=BOOL,
    propagation=enum("private", "shared", "slave", "shared_slave", "unbindable", "unknown"),
)
MOUNT["properties"]["measurement_scope"] = enum("container_namespace")
CONTAINER = obj(
    alias=ALIAS_RULE, state=enum("populated_cgroup", "empty_cgroup", "not_visible", "unknown"),
    resource_status=enum("ok", "partial", "not_available"),
    resources=VALUE_SCHEMAS["docker_containers"],
    mount_status=enum("ok", "not_available", "unsupported", "changed", "limit"),
    mounts=array(MOUNT, MAX_MOUNTS),
)
DOCKER_SCOPE = obj(
    snapshot_version=enum(1),
    observed_at=STAMP,
    daemon_active=nullable(BOOL),
    discovery=DOCKER_DISCOVERY,
    containers=array(CONTAINER, MAX_CONTAINERS),
)
DOCKER_SCOPE["properties"]["coverage"] = obj(
    status=enum(*DOCKER_COVERAGE_STATES),
    active_count=nullable(integer(MAX_CONTAINERS)),
)
DOCKER = obj(
    status=enum("partial", "not_configured", "not_available", "stale", "error"),
    installed_components=array(PACKAGE_ROW, 24),
    snapshot=nullable(DOCKER_SCOPE),
)
INVENTORY = obj(packages=PACKAGES, docker=DOCKER)
COMPONENTS = frozenset({
    "docker.io", "docker-ce", "docker-ce-cli", "docker-ce-rootless-extras", "docker-cli",
    "docker-compose", "docker-compose-v2", "docker-compose-plugin", "docker-buildx", "docker-buildx-plugin",
    "containerd", "containerd.io", "runc", "crun",
})



def check_docker_discovery(snapshot):
    coverage = snapshot.get("coverage")
    if snapshot["discovery"] != ACTIVE_DOCKER_DISCOVERY:
        if coverage is not None:
            raise ValueError("docker_coverage_scope")
        return
    if coverage is None:
        raise ValueError("docker_coverage_missing")
    count = coverage["active_count"]
    rows = snapshot["containers"]
    if any(row["state"] != "populated_cgroup" for row in rows) or (
        count is not None and count < len(rows)
    ) or (coverage["status"] == "complete" and count != len(rows)):
        raise ValueError("docker_coverage_count")
