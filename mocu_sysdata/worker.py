"""Keep library output and blocking reads outside the report process."""
import os
import sys

from .collectors import read_apt, read_disks
from .contracts import MAX_INPUT, decode, encode


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("apt", "disk"):
        return 2
    output = os.dup(1)
    with os.fdopen(output, "wb") as result, open(os.devnull, "wb") as discard:
        os.dup2(discard.fileno(), 1)
        os.dup2(discard.fileno(), 2)
        try:
            raw = sys.stdin.buffer.read(MAX_INPUT + 1)
            if len(raw) > MAX_INPUT:
                return 2
            reader = read_apt if sys.argv[1] == "apt" else read_disks
            result.write(encode(reader(decode(raw))))
            return 0
        except Exception:
            return 1


if __name__ == "__main__":
    sys.exit(main())
