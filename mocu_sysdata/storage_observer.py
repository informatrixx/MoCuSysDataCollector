"""Count allocated blocks for approved directories without reading file contents."""
import os
import stat
import sys
import time

from .contracts import ALIAS, SafeParser, decode, fields, matches, now, path_value, protected_file
from .fleet import publish
from .mount_observer import mount_id

CONFIG = "/etc/mocu-sysdata-collector/storage-categories.json"
CATEGORIES = ("journal", "logs", "package_cache", "container_data", "backups")
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
MAX_ENTRIES = 100000
MAX_DEPTH = 32
DEADLINE_SECONDS = 10


def open_directory(path):
    descriptor = os.open("/", DIRECTORY)
    try:
        for component in path.split("/")[1:]:
            child = os.open(component, DIRECTORY, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def allocated_bytes(path, *, max_entries=MAX_ENTRIES, deadline_seconds=DEADLINE_SECONDS):
    deadline = time.monotonic() + deadline_seconds
    descriptor = open_directory(path)
    try:
        device = os.fstat(descriptor).st_dev
        identity = mount_id(descriptor)
        if identity is None:
            raise ValueError("storage_mount_identity")
        hard_links = set()
        visited = 0

        def accumulate(directory, depth):
            nonlocal visited
            if depth > MAX_DEPTH:
                raise ValueError("storage_depth")
            size = os.fstat(directory).st_blocks * 512
            with os.scandir(directory) as entries:
                for entry in entries:
                    visited += 1
                    if visited > max_entries or time.monotonic() >= deadline:
                        raise ValueError("storage_budget")
                    info = entry.stat(follow_symlinks=False)
                    if info.st_dev != device:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        child = os.open(entry.name, DIRECTORY, dir_fd=directory)
                        try:
                            opened = os.fstat(child)
                            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                                raise ValueError("storage_changed")
                            if mount_id(child) == identity:
                                size += accumulate(child, depth + 1)
                        finally:
                            os.close(child)
                    elif stat.S_ISREG(info.st_mode):
                        if info.st_nlink <= 1 or info.st_ino not in hard_links:
                            size += info.st_blocks * 512
                        if info.st_nlink > 1:
                            hard_links.add(info.st_ino)
            return size

        size = accumulate(descriptor, 0)
        if not 0 <= size < 2**63:
            raise ValueError("storage_size")
        return size
    finally:
        os.close(descriptor)


def main():
    parser = SafeParser(prog="mocu-fleet-storage")
    parser.add_argument("alias")
    args = parser.parse_args()
    try:
        config = decode(protected_file(CONFIG, 0))
        if not isinstance(config, dict) or not matches(args.alias, ALIAS) or args.alias not in config:
            raise ValueError("storage_alias")
        spec = config[args.alias]
        fields(spec, ("category", "path"))
        path = path_value(spec["path"])
        if spec["category"] not in CATEGORIES or path == "/":
            raise ValueError("storage_scope")
        start = time.monotonic()
        values = {"category": spec["category"], "allocated_bytes": None}
        try:
            values["allocated_bytes"] = allocated_bytes(path)
        except (OSError, ValueError):
            pass
        publish("storage_categories", args.alias, {"observed_at": now(),
                "window_seconds": int(time.monotonic() - start), "values": values})
        return 0
    except (OSError, ValueError, RecursionError):
        print("storage_observation_unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
