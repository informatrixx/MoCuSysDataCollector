"""Keep library output and blocking reads outside the report process."""
import os
import sys

from .collectors import read_apt, read_disks
from .contracts import MAX_INPUT, decode, encode


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in (
        "apt", "disk", "system", "interfaces", "disk_v2", "services", "clock", "package_inventory",
        "nodesource_inventory", "monitor_services", "monitor_timers", "monitor_mounts", "monitor_cron",
    ):
        return 2
    output = os.dup(1)
    with os.fdopen(output, "wb") as result, open(os.devnull, "wb") as discard:
        os.dup2(discard.fileno(), 1)
        os.dup2(discard.fileno(), 2)
        try:
            raw = sys.stdin.buffer.read(MAX_INPUT + 1)
            if len(raw) > MAX_INPUT:
                return 2
            options = decode(raw)
            source = sys.argv[1]
            if source == "apt":
                if isinstance(options, dict):
                    data = read_apt(options["codenames"], details=True, official_only=options.get("official_only", False),
                                    source_matches=options.get("source_matches", False),
                                    monitor_policy=options.get("monitor_policy", False), policy_proofs=options.get("policy_proofs", False))
                else:
                    data = read_apt(options)
            elif source == "disk":
                data = read_disks(options)
            elif source == "package_inventory":
                from .fleet_inventory import read_packages
                data = read_packages()
            elif source == "nodesource_inventory":
                from .nodesource import read_public_packages
                data = read_public_packages()
            elif source == "monitor_cron":
                from .cron import read_sources

                data = read_sources(options)
            elif source.startswith("monitor_"):
                from . import monitoring

                reader = {"monitor_services": monitoring.services, "monitor_timers": monitoring.timers,
                          "monitor_mounts": monitoring.mounts}[source]
                data = reader(options)
            else:
                from .metrics import dbus, system_metrics, interface_metrics, disk_metrics, service_metrics

                if source == "clock":
                    data = dbus("get-property", "org.freedesktop.timedate1", "/org/freedesktop/timedate1",
                                "org.freedesktop.timedate1", "NTPSynchronized")
                elif source == "interfaces":
                    data = interface_metrics(options["interfaces"], options["seconds"])
                else:
                    reader = {"system": system_metrics, "disk_v2": disk_metrics, "services": service_metrics}[source]
                    data = reader(options)
            result.write(encode(data))
            return 0
        except Exception:
            return 1


if __name__ == "__main__":
    sys.exit(main())
