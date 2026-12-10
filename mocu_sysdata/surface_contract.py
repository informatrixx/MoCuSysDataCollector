"""Vocabulary for local socket and software identity observations."""
from .contracts import ARCH, PACKAGE, VERSION
from .fleet_contract import ALIAS_RULE, BOOL, STAMP, array, enum, integer, nullable, obj, string
from .inventory_contract import DOCKER_COVERAGE_STATES, DOCKER_DISCOVERY, MAX_CONTAINERS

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
RELEASE_NUMBER = r"(?:0|[1-9][0-9]*)"
PRERELEASE_ID = rf"(?:{RELEASE_NUMBER}|[0-9]*[A-Za-z-][A-Za-z0-9-]*)"
SEMVER = (rf"{RELEASE_NUMBER}\.{RELEASE_NUMBER}\.{RELEASE_NUMBER}"
          rf"(?:-{PRERELEASE_ID}(?:\.{PRERELEASE_ID})*)?"
          r"(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?")
PYPI_VERSION = (rf"(?:{RELEASE_NUMBER}!)?{RELEASE_NUMBER}(?:\.{RELEASE_NUMBER})*"
                rf"(?:(?:a|b|rc){RELEASE_NUMBER})?(?:\.post{RELEASE_NUMBER})?(?:\.dev{RELEASE_NUMBER})?"
                r"(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?")
COMPONENT_VERSIONS = {
    "Debian": VERSION, "npm": SEMVER, "PyPI": PYPI_VERSION,
    "Go": rf"v?{SEMVER}", "crates.io": SEMVER, "Maven": r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}",
}
COMPONENT = {"oneOf": [
    obj(ecosystem=enum(ecosystem), name=string(r"[A-Za-z0-9@][A-Za-z0-9@._:/+\-]{0,191}", 192),
        version=string(rf"^(?:{pattern})(?![\s\S])", 128))
    for ecosystem, pattern in COMPONENT_VERSIONS.items()
]}
BUILD = obj(**BUILD_KEY["properties"], components=array(COMPONENT, 4096))
BUILD["properties"]["sbom_omitted"] = integer(100000)
DISCOVERY = obj(mode=DOCKER_DISCOVERY, status=enum(*DOCKER_COVERAGE_STATES, "scoped"),
                active_count=nullable(integer(MAX_CONTAINERS)), observed_count=integer(MAX_CONTAINERS))
BUILDS = obj(status=enum("observed", "partial", "unavailable", "limit"),
             observed_at=nullable(STAMP), omitted=nullable(integer()), entries=array(BUILD, 128))
BUILDS["properties"]["discovery"] = DISCOVERY
RUNTIME_BUILD = obj(alias=ALIAS_RULE, **BUILD_KEY["properties"])
IMAGE_EVIDENCE = obj(observed_at=nullable(STAMP), status=enum("observed", "partial", "unavailable"),
                     omitted=nullable(integer()), entries=array(RUNTIME_BUILD, 128))
IMAGE_EVIDENCE["properties"]["discovery"] = DISCOVERY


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
