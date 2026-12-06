"""Closed input and output contracts."""
import argparse
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

ALIAS = r"[a-z][a-z0-9-]{0,31}"
EMAIL = r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}@[a-zA-Z0-9][a-zA-Z0-9.\-]{0,188}\.[a-zA-Z]{2,63}"
VERSION = r"[0-9][A-Za-z0-9.+:~\-]{0,127}"
PACKAGE = r"[a-z0-9][a-z0-9+.-]{0,127}"
ARCH = r"[a-z0-9][a-z0-9-]{0,23}"
UTC_TIME = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
MAX_REPORT = 64 * 1024
MAX_INPUT = 16 * 1024
SCHEMA = json.loads(Path(__file__).with_name("linux-status-v1.schema.json").read_text())


class SafeParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message):
        self.exit(2, "invalid_arguments\n")


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def timestamp(value):
    if not matches(value, UTC_TIME):
        raise ValueError("timestamp")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_key")
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def validate(value, rule=SCHEMA):
    # The published schema uses this closed subset of JSON Schema.
    if "oneOf" in rule:
        matched = False
        for choice in rule["oneOf"]:
            try:
                validate(value, choice)
            except ValueError:
                continue
            if matched:
                raise ValueError("oneOf")
            matched = True
        if not matched:
            raise ValueError("oneOf")
        return
    if "enum" in rule:
        if not any(type(value) is type(item) and value == item for item in rule["enum"]):
            raise ValueError("enum")
        return
    types = rule["type"]
    if isinstance(types, str):
        types = [types]
    names = {dict: "object", list: "array", str: "string", int: "integer", bool: "boolean", type(None): "null"}
    kind = names.get(type(value))
    if kind not in types:
        raise ValueError("type")
    if kind == "object":
        properties = rule["properties"]
        if not set(rule["required"]).issubset(value) or value.keys() - properties.keys():
            raise ValueError("fields")
        for key, field in value.items():
            validate(field, properties[key])
    elif kind == "array":
        if len(value) > rule["maxItems"]:
            raise ValueError("size")
        for field in value:
            validate(field, rule["items"])
    elif kind == "string":
        if len(value) > rule["maxLength"] or not matches(value, rule["pattern"]):
            raise ValueError("string")
        if rule.get("format") == "date-time":
            timestamp(value)
    elif kind == "integer":
        if not rule["minimum"] <= value <= rule["maximum"]:
            raise ValueError("range")


def path_value(value):
    if not isinstance(value, str) or not value.startswith("/") or len(value) > 1024:
        raise ValueError("path")
    if Path(value).as_posix() != value or ".." in Path(value).parts or value.startswith("//"):
        raise ValueError("path")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("path")
    return value


def protected_file(path, uid, limit=MAX_INPUT, *, read=True, protect_parents=True, check_metadata_size=True):
    """Open a protected file by descriptor and cap the bytes read.

    Only selected sysfs attributes use the byte limit alone because the kernel
    can report a page size for scalar values.
    """
    parts = Path(path_value(str(path))).parts
    if len(parts) < 2:
        raise ValueError("file_path")
    dirs = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open("/", dirs)
    try:
        for index, part in enumerate(parts[1:-1], start=1):
            child = os.open(part, dirs, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            info = os.fstat(descriptor)
            sticky_tmp = index == 1 and part == "tmp" and (
                info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            )
            if protect_parents and (info.st_uid not in (0, uid) or (info.st_mode & 0o022 and not sticky_tmp)):
                raise ValueError("directory_permissions")
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
                raise ValueError("file_permissions")
            if check_metadata_size and info.st_size > limit:
                raise ValueError("file_size")
            if not read:
                return None
            raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("file_size")
            return raw
    finally:
        os.close(descriptor)


def fields(value, expected):
    if not isinstance(value, dict) or set(value) != set(expected):
        raise ValueError("fields")


def export_spec(value):
    fields(value, ("path", "uid"))
    path_value(value["path"])
    if type(value["uid"]) is not int or not 0 <= value["uid"] < 2**32 - 1:
        raise ValueError("uid")


def config_values(value):
    fields(value, ("environment", "host_id", "sender", "recipient", "apt_codenames",
                   "apt_success", "reboot_marker", "filesystems", "backup", "docker"))
    if value["environment"] not in ("sandbox", "production") or not matches(value["host_id"], ALIAS):
        raise ValueError("identity")
    if any(not matches(value[key], EMAIL) or len(value[key]) > 254 for key in ("sender", "recipient")):
        raise ValueError("address")
    codenames = value["apt_codenames"]
    if not isinstance(codenames, list) or len(codenames) > 16 or any(
        not matches(name, ALIAS) for name in codenames
    ) or len(set(codenames)) != len(codenames):
        raise ValueError("codenames")
    for key in ("apt_success", "reboot_marker"):
        if value[key] is not None:
            export_spec(value[key])
    for key in ("filesystems", "backup", "docker"):
        items = value[key]
        if not isinstance(items, dict) or len(items) > 32 or any(not matches(alias, ALIAS) for alias in items):
            raise ValueError("aliases")
    for path in value["filesystems"].values():
        path_value(path)
    for spec in value["backup"].values():
        export_spec(spec)
    for item in value["docker"].values():
        fields(item, ("image", "platform", "export"))
        if any(not matches(item[key], r"[A-Za-z0-9][A-Za-z0-9.:/@_+\-]{0,255}") for key in ("image", "platform")):
            raise ValueError("image")
        if item["export"] is not None:
            export_spec(item["export"])
    return value


def load_config(path):
    uid = os.lstat(path).st_uid
    if uid not in (0, os.geteuid()):
        raise ValueError("config_owner")
    config = config_values(decode(protected_file(path, uid, protect_parents=False)))
    if config["environment"] == "production":
        if uid != 0:
            raise ValueError("config_owner")
        config = config_values(decode(protected_file(path, uid)))
    return config
