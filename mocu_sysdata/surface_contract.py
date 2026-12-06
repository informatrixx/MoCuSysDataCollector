"""Vocabulary for local socket and software identity observations."""
from .contracts import ARCH, PACKAGE, VERSION
from .fleet_contract import ALIAS_RULE, BOOL, STAMP, array, enum, integer, nullable, obj, string

MAX_LISTENERS = 512
MAX_SURFACE_BYTES = 192 * 1024
OWNER = obj(alias=ALIAS_RULE, container=nullable(ALIAS_RULE),
            executable=enum("current_file", "replaced", "unknown"),
            package=nullable(string(PACKAGE, 128)), arch=nullable(string(ARCH, 24)))
OWNER["properties"]["unit"] = nullable(ALIAS_RULE)
LISTENER = obj(alias=ALIAS_RULE, protocol=enum("tcp", "udp", "unix"),
               family=enum("ipv4", "ipv6", "unix"), port=nullable(integer(65535, 1)),
               binding=enum("loopback", "wildcard", "specific", "local"),
               ownership=enum("observed", "ambiguous", "unavailable"),
               owners=array(OWNER, 4))
SURFACE = obj(observed_at=nullable(STAMP),
              status=enum("complete", "partial", "limit", "unavailable"),
              ownership_status=enum("complete", "partial", "unavailable"),
              observed_count=nullable(integer()),
              scope=enum("host_network_namespace"),
              ipv4_forwarding=nullable(BOOL), ipv6_forwarding=nullable(BOOL),
              listeners=array(LISTENER, MAX_LISTENERS))
BUILD_KEY = obj(digest=string(r"sha256:[a-f0-9]{64}", 71),
                arch=string(ARCH, 24))
COMPONENT = obj(ecosystem=enum("Debian", "npm", "PyPI", "Go", "crates.io", "Maven"),
                name=string(r"[A-Za-z0-9@][A-Za-z0-9@._:/+\-]{0,191}", 192),
                version=string(VERSION, 128))
BUILD = obj(**BUILD_KEY["properties"], components=array(COMPONENT, 4096))
BUILDS = obj(status=enum("observed", "partial", "unavailable", "limit"),
             observed_at=nullable(STAMP), omitted=integer(), entries=array(BUILD, 128))
RUNTIME_BUILD = obj(alias=ALIAS_RULE, **BUILD_KEY["properties"])
IMAGE_EVIDENCE = obj(observed_at=nullable(STAMP), status=enum("observed", "partial", "unavailable"),
                     omitted=integer(), entries=array(RUNTIME_BUILD, 128))


def check_surface(surface, *, projected=False):
    rows = surface["listeners"]
    count = surface["observed_count"]
    if len({row["alias"] for row in rows}) != len(rows) or (
        count is not None and count < len(rows)
    ) or (surface["status"] == "complete" and count != len(rows)):
        raise ValueError("socket_inventory_count")
    for row in rows:
        unix = row["protocol"] == "unix"
        if unix != (row["family"] == "unix") or unix != (row["port"] is None) or unix != (row["binding"] == "local"):
            raise ValueError("socket_inventory_family")
        if projected and any((owner["package"] is None) != (owner["arch"] is None) for owner in row["owners"]):
            raise ValueError("socket_inventory_owner")
