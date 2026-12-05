"""Optional v3 observations for the native fleet monitoring profile."""
from .contracts import ARCH, PACKAGE, VERSION
from .fleet_contract import ALIAS_RULE, BOOL, COUNT, STAMP, SYSTEM_STATES, array, enum, integer, nullable, obj, string

MAX_CHECKS = 16
MAX_APT_ROWS = 160
MAX_CRON_SCHEDULES = 64
MAX_CRON_EXPRESSION = 128
UNIT_STATES = ("loaded", "not_found", "masked", "bad_setting", "error", "stub", "merged")
UNIT_FILE_STATES = ("enabled", "enabled_runtime", "disabled", "static", "masked", "masked_runtime", "indirect",
                    "generated", "transient", "linked", "linked_runtime", "alias", "bad")
SUB_STATES = ("running", "exited", "dead", "failed", "auto_restart", "start", "stop", "waiting", "elapsed",
              "listening", "start_pre", "start_post", "stop_post", "final_sigterm", "final_sigkill", "deactivating")
JOB_RESULTS = ("success", "exit_code", "signal", "core_dump", "timeout", "watchdog", "resources", "start_limit_hit",
               "protocol", "oom_kill", "dependency", "skipped")
FILESYSTEMS = ("ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "bcachefs", "tmpfs",
               "nfs", "nfs4", "cifs", "smb3", "overlay", "fuse")
INTERFACE_COUNTERS = tuple(f"{direction}_{kind}" for direction in ("rx", "tx") for kind in ("bytes", "errors", "drops"))
SYSTEM_COUNTERS = ("swap_pages_in", "swap_pages_out", "oom_kills")


def observation(**values):
    return obj(alias=ALIAS_RULE, observed_at=STAMP, status=enum("ok", "partial", "not_available", "error"),
               **{name: nullable(rule) for name, rule in values.items()})


UNIT = observation(load=enum(*UNIT_STATES), active=SYSTEM_STATES, sub=enum(*SUB_STATES),
                   enablement=enum(*UNIT_FILE_STATES), active_since=STAMP, restart_count=COUNT, result=enum(*JOB_RESULTS),
                   exit_status=integer(255), started_at=STAMP, finished_at=STAMP, socket_active=SYSTEM_STATES)
TIMER = observation(load=enum(*UNIT_STATES), active=SYSTEM_STATES, active_since=STAMP, persistent=BOOL, job_matches=BOOL,
                    last_trigger_at=STAMP, next_trigger_at=STAMP, next_clock=enum("realtime", "monotonic"),
                    job_active=SYSTEM_STATES, job_result=enum(*JOB_RESULTS), job_exit_status=integer(255),
                    job_started_at=STAMP, job_finished_at=STAMP, last_success_at=STAMP)
MOUNT = observation(present=BOOL, matches=BOOL, filesystem=enum(*FILESYSTEMS), read_only=BOOL, total_bytes=COUNT,
                    free_bytes=COUNT, available_bytes=COUNT, total_inodes=COUNT, free_inodes=COUNT, same_mount=BOOL)
MOUNT["properties"]["measurement_scope"] = enum("host", "collector_namespace", "container_namespace", "unknown")
INTERFACE = observation(carrier=BOOL, state=enum("up", "down", "unknown", "dormant", "lowerlayerdown", "testing", "notpresent"),
                        mtu=integer(1048576), window_seconds=COUNT, samples=integer(96), counter_reset=BOOL,
                        bond_members=integer(64), bond_members_up=integer(64), bond_failover=BOOL,
                        **{f"{key}_delta": COUNT for key in INTERFACE_COUNTERS})
SYSTEM = observation(boot_changed=BOOL, window_seconds=COUNT, samples=integer(96), counter_reset=BOOL,
                     **{f"{key}_delta": COUNT for key in SYSTEM_COUNTERS})
SYSTEM["properties"].update(daily_coverage=enum("sufficient", "insufficient"), expected_samples=integer(96),
                            clock_discontinuity=nullable(BOOL), cpu_samples=integer(96), cpu_window_seconds=nullable(COUNT))
APT_POLICY_ROW = obj(
    package=string(PACKAGE, 128), arch=string(ARCH, 24), installed=string(VERSION, 128),
    candidate=nullable(string(VERSION, 128)), candidate_source=nullable(string(PACKAGE, 128)),
    candidate_source_version=nullable(string(VERSION, 128)), candidate_security=nullable(BOOL),
    candidate_suites=array(ALIAS_RULE, 16), held=BOOL,
    priority=nullable(integer(1000000, -1000000)), plan=enum("unknown", "solvable", "blocked", "removals"),
)
CRON_SCHEDULES = {
    "schedules": array(string(r"^(?:@reboot|[0-9*/,-]+(?: [0-9*/,-]+){4})$", MAX_CRON_EXPRESSION), MAX_CRON_SCHEDULES),
    "omitted": COUNT, "unsupported": COUNT,
}
CRON_EXPORT = obj(schema_version=enum(1), observed_at=STAMP, read_state=enum("read", "unavailable"), **CRON_SCHEDULES)
CRON_SOURCE = obj(alias=ALIAS_RULE, source=enum("system", "system_file", "user_export"),
                  status=enum("ok", "partial", "stale", "not_available", "error"),
                  observed_at=nullable(STAMP), **CRON_SCHEDULES)
MONITORING = obj(version=enum(1), services=array(UNIT, MAX_CHECKS), timers=array(TIMER, MAX_CHECKS),
                 mounts=array(MOUNT, MAX_CHECKS), interfaces=array(INTERFACE, MAX_CHECKS), system=nullable(SYSTEM),
                 apt=obj(status=enum("not_configured", "ok", "partial", "not_available"),
                         omitted=COUNT, candidates=array(APT_POLICY_ROW, MAX_APT_ROWS)))
MONITORING["properties"]["cron"] = array(CRON_SOURCE, MAX_CHECKS)

MONITORING["properties"]["host_mounts"] = array(MOUNT, MAX_CHECKS)

APT_POLICY = MONITORING["properties"]["apt"]
APT_POLICY["properties"].update(source=enum("approved_export"), observed_at=STAMP, index_updated_at=STAMP,
                                evaluated_count=COUNT, installed_count=COUNT, generation_verified=BOOL)
APT_POLICY_EXPORT = obj(schema_version=enum(2), observed_at=STAMP, index_updated_at=STAMP,
                        generation=obj(device=COUNT, inode=COUNT, changed_ns=COUNT, size=COUNT),
                        evaluated_count=COUNT, installed_count=COUNT, omitted=COUNT,
                        candidates=array(APT_POLICY_ROW, MAX_APT_ROWS))
