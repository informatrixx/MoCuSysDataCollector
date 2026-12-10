"""Closed observations from the host security producer."""
from .contracts import VERSION
from .fleet_contract import ALIAS_RULE, BOOL, STAMP, array, enum, integer, nullable, obj, string

POLICY = enum("accept", "drop", "reject")
PORT = integer(65535, 1)
FIREWALL = obj(family=enum("ipv4", "ipv6"), input_policies=array(POLICY, 8),
               forward_policies=array(POLICY, 8), input_rules=integer(), docker_user_rules=nullable(integer()))
NAT = obj(family=enum("ipv4", "ipv6"), protocol=enum("tcp", "udp"), port=PORT,
          target_port=nullable(PORT), source_selector=BOOL, destination_selector=BOOL,
          interface_selector=BOOL)
SSH = obj(password=nullable(BOOL), pubkey=nullable(BOOL), keyboard_interactive=nullable(BOOL),
          root=nullable(enum("yes", "no", "prohibit-password", "forced-commands-only")),
          x11_forwarding=nullable(BOOL), agent_forwarding=nullable(BOOL),
          tcp_forwarding=nullable(enum("yes", "no", "local", "remote")))
SSH_EXPORT = obj(observed_at=STAMP, values=SSH)
SAMBA = obj(shares=integer(), guest_shares=integer(), guest_writable_shares=integer())
SERVICE = obj(alias=ALIAS_RULE, executable=enum("current_file", "replaced", "inactive", "unknown"))
PUBLICATION = obj(container=ALIAS_RULE, family=enum("ipv4", "ipv6"), protocol=enum("tcp", "udp"),
                  port=PORT, target_port=PORT, binding=enum("loopback", "restricted", "all"))
PUBLICATIONS = obj(observed_at=STAMP, entries=array(PUBLICATION, 64))
CERTIFICATE = obj(alias=ALIAS_RULE, expires_at=nullable(STAMP))
HOST_SECURITY = obj(
    status=enum("ok", "partial", "not_available", "stale", "error"),
    observed_at=nullable(STAMP),
    firewall_status=enum("observed", "partial", "not_available"),
    firewall=array(FIREWALL, 2), nat=array(NAT, 64),
    nat_omitted=nullable(integer()), ssh=nullable(SSH), samba=nullable(SAMBA),
    services=array(SERVICE, 16), running_kernel_source=nullable(string(VERSION, 128)),
    running_kernel_release=nullable(string(r"[0-9][a-z0-9.+~\-]{0,95}", 96)),
    docker_publications=nullable(PUBLICATIONS),
    local_certificates=array(CERTIFICATE, 16),
)
HOST_SECURITY["properties"]["kernel_build_verified"] = BOOL
HOST_SECURITY_EXPORT = {**HOST_SECURITY, "properties": {
    **HOST_SECURITY["properties"], "local_kernel_build_id": string(r"(?:[a-f0-9]{2}){16,64}", 128),
}}
