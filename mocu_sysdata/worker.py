"""Keep library output and blocking reads outside the report process."""
import os
import sys

from .collectors import read_apt, read_disks
from .contracts import MAX_INPUT, decode, encode


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("apt", "disk", "system", "interfaces", "disk_v2", "services", "clock"):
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
                data = read_apt(options["codenames"], details=True) if isinstance(options, dict) else read_apt(options)
            elif source == "disk":
                data = read_disks(options)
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
