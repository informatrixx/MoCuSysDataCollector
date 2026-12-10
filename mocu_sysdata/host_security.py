"""Project local service and firewall metadata into bounded, protected observations."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import selectors
import shlex
import subprocess
import time

from .contracts import SafeParser, decode, encode, matches, now, protected_file, timestamp, validate
from .host_security_contract import HOST_SECURITY_EXPORT, PUBLICATIONS, SSH_EXPORT
from . import kernel_evidence
from .mail import atomic_write

EXPORT = Path("/run/mocu-fleet-host-security/observations.json")
DEPLOYMENT_PORTS = Path("/run/mocu-sysdata-collector/security/published-ports.json")
DEPLOYMENT_SSH = Path("/run/mocu-sysdata-collector/security/ssh.json")
MAX_BYTES = 16 * 1024
MAX_COMMAND_BYTES = 512 * 1024
MAX_OBSERVATION_AGE = timedelta(minutes=20)


def command(*args):
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}) as proc:
        # Bound both wall time and output, including subprocesses with partial output.
        until = time.monotonic() + 4
        data = bytearray()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while len(data) <= MAX_COMMAND_BYTES:
                    if not selector.select(max(0, until - time.monotonic())):
                        raise ValueError("observer_deadline")
                    chunk = os.read(proc.stdout.fileno(), min(65536, MAX_COMMAND_BYTES + 1 - len(data)))
                    if not chunk:
                        if proc.wait(timeout=max(0, until - time.monotonic())):
                            raise ValueError("observer_command")
                        return data.decode("utf-8")
                    data.extend(chunk)
            raise ValueError("observer_size")
        finally:
            if proc.poll() is None:
                proc.kill()


def ssh_values(raw):
    values = dict(line.split(maxsplit=1) for line in raw.splitlines() if len(line.split(maxsplit=1)) == 2)
    bits = {"yes": True, "no": False}
    root = values.get("permitrootlogin")
    tcp = values.get("allowtcpforwarding")
    return {"password": bits.get(values.get("passwordauthentication")),
            "pubkey": bits.get(values.get("pubkeyauthentication")),
            "keyboard_interactive": bits.get(values.get("kbdinteractiveauthentication")),
            "root": "prohibit-password" if root == "without-password" else root if root in (
                "yes", "no", "prohibit-password", "forced-commands-only") else None,
            "x11_forwarding": bits.get(values.get("x11forwarding")),
            "agent_forwarding": bits.get(values.get("allowagentforwarding")),
            "tcp_forwarding": tcp if tcp in ("yes", "no", "local", "remote") else None}


def ssh_observation(instant):
    try:
        values = ssh_values(command("/usr/sbin/sshd", "-G", "-e"))
        if any(value is not None for value in values.values()):
            return values
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    exported = decode(protected_file(DEPLOYMENT_SSH, 0, MAX_BYTES))
    validate(exported, SSH_EXPORT)
    if timedelta(0) <= instant - timestamp(exported["observed_at"]) < MAX_OBSERVATION_AGE:
        return exported["values"]
    return None


def samba_values(raw):
    shares = []
    defaults = {"guest ok": "no", "read only": "yes"}
    current = None
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = defaults if line.lower() == "[global]" else {}
            if current is not defaults:
                shares.append(current)
        elif current is not None:
            name, sep, value = line.partition("=")
            if sep and name.strip().lower() in ("guest ok", "read only"):
                truth = value.strip().lower()
                if truth not in ("yes", "no"):
                    raise ValueError("samba_boolean")
                current[name.strip().lower()] = truth
    effective = [defaults | share for share in shares]
    guests = [share for share in effective if share["guest ok"] == "yes"]
    return {"shares": len(shares), "guest_shares": len(guests),
            "guest_writable_shares": sum(share.get("read only") == "no" for share in guests)}


def nat_rules(raw, family):
    rows, omitted = [], 0
    table = None
    for line in raw.splitlines():
        if line.startswith("*"):
            table = line[1:]
        if table != "nat" or not line.startswith("-A "):
            continue
        tokens = shlex.split(line)
        options = dict(zip(tokens, tokens[1:]))
        if options.get("-j") not in ("DNAT", "REDIRECT"):
            continue
        proto, port = options.get("-p"), options.get("--dport")
        if proto not in ("tcp", "udp") or not matches(port, r"[0-9]{1,5}") or not 1 <= int(port) <= 65535:
            omitted += 1
            continue
        target = options.get("--to-ports") or options.get("--to-destination", "").rsplit(":", 1)[-1]
        # An unbracketed IPv6 destination without an explicit port ends in a number too.
        if family == "ipv6" and "--to-destination" in options and "]:" not in options["--to-destination"]:
            target = ""
        match_set = {scope for idx, token in enumerate(tokens[:-2]) if token == "--match-set"
                     for scope in tokens[idx + 2].split(",")}
        rows.append({"family": family, "protocol": proto, "port": int(port),
                     "target_port": int(target) if matches(target, r"[0-9]{1,5}") and 1 <= int(target) <= 65535 else None,
                     "source_selector": "-s" in options or "--src-range" in options or "src" in match_set,
                     "destination_selector": "-d" in options or "--dst-range" in options or "dst" in match_set,
                     "interface_selector": any(key in tokens for key in ("-i", "-o"))})
    return rows, omitted


def firewall_values(nft, compat):
    sources = {"ipv4": {"ip", "inet"}, "ipv6": {"ip6", "inet"}}
    chains, counts, custom_nat = [], {}, 0
    for item in nft["nftables"]:
        if "chain" in item:
            chains.append(item["chain"])
        if "rule" in item:
            row = item["rule"]
            key = row["family"], row["table"], row["chain"]
            counts[key] = counts.get(key, 0) + 1
            # Native nftables NAT has its own expression format. Until projected,
            # mark the NAT view partial rather than implying it was empty.
            custom_nat += sum("dnat" in expression or "redirect" in expression for expression in row["expr"])
    firewalls, nat, omitted = [], [], custom_nat
    for family, names in sources.items():
        hooks = [row for row in chains if row["family"] in names]
        policies = {}
        for hook in ("input", "forward"):
            selected = [row for row in hooks if row.get("hook") == hook]
            policies[hook] = sorted({row["policy"] for row in selected if row.get("policy") in ("accept", "drop", "reject")})
        inputs = [(row["family"], row["table"], row["name"]) for row in hooks if row.get("hook") == "input"]
        docker = [counts.get((row["family"], row["table"], row["name"]), 0)
                  for row in hooks if row["name"] == "DOCKER-USER"]
        firewalls.append({"family": family, "input_policies": policies["input"], "forward_policies": policies["forward"],
                          "input_rules": sum(counts.get(key, 0) for key in inputs),
                          "docker_user_rules": sum(docker) if docker else None})
        rules, skipped = nat_rules(compat[family], family)
        nat.extend(rules)
        omitted += skipped
    return firewalls, nat[:64], omitted + max(0, len(nat) - 64)


def executable(unit):
    value = command("/usr/bin/systemctl", "show", "--property=MainPID", "--value", "--", unit).strip()
    if not matches(value, r"[0-9]{1,10}"):
        return "unknown"
    if value == "0":
        return "inactive"
    link = Path("/proc") / value / "exe"
    path = os.readlink(link)
    if not path.startswith("/"):
        return "unknown"
    target = Path(path.removesuffix(" (deleted)"))
    if not target.is_file() or not os.path.samestat(link.stat(), target.stat()):
        return "replaced"
    return "current_file"


def empty(status):
    return {"status": status, "observed_at": None, "firewall_status": "not_available",
            "firewall": [], "nat": [], "nat_omitted": None, "ssh": None, "samba": None,
            "services": [], "running_kernel_source": None, "running_kernel_release": None,
            "kernel_build_verified": False,
            "docker_publications": None, "local_certificates": []}


def sample(profile):
    value = empty("ok")
    release = os.uname().release
    if matches(release, r"[0-9][a-z0-9.+~\-]{0,95}"):
        value["running_kernel_release"] = release
        proof = kernel_evidence.lookup(release)
        if proof is not None:
            value.update(running_kernel_source=proof["source_version"], kernel_build_verified=True,
                         local_kernel_build_id=proof["build_id"])
    failures = (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError)
    groups = profile["services"]
    for alias, path in sorted(profile["local_certificates"].items()):
        expiry = None
        try:
            result = command("/usr/bin/openssl", "x509", "-noout", "-enddate", "-in", path).strip()
            if result.startswith("notAfter="):
                expiry = datetime.strptime(result[9:], "%b %d %H:%M:%S %Y GMT").replace(
                    tzinfo=timezone.utc
                ).strftime("%Y-%m-%dT%H:%M:%SZ")
        except failures:
            pass
        value["local_certificates"].append({"alias": alias, "expires_at": expiry})
    for alias, item in sorted(groups.items()):
        try:
            state = executable(item["unit"])
        except failures:
            state = "unknown"
        value["services"].append({"alias": alias, "executable": state})
    for key, read in (
        ("ssh", lambda: ssh_observation(timestamp(now()))),
        ("samba", lambda: samba_values(command("/usr/bin/testparm", "-s"))),
    ):
        try:
            value[key] = read()
        except failures:
            pass
    try:
        nft = decode(command("/usr/sbin/nft", "-j", "list", "ruleset").encode())
        compat = {family: command("/usr/sbin/" + name) for family, name in (
            ("ipv4", "iptables-save"), ("ipv6", "ip6tables-save"))}
        value["firewall"], value["nat"], value["nat_omitted"] = firewall_values(nft, compat)
        legacy_rules = any(command("/usr/sbin/" + name).strip() for name in (
            "iptables-legacy-save", "ip6tables-legacy-save"
        ))
        value["firewall_status"] = "partial" if value["nat_omitted"] or legacy_rules else "observed"
    except failures:
        pass
    if value["firewall_status"] != "observed" or any(value[key] is None for key in (
        "ssh", "samba", "running_kernel_source"
    )) or any(row["executable"] == "unknown" for row in value["services"]):
        value["status"] = "partial"
    value["observed_at"] = now()
    validate(value, HOST_SECURITY_EXPORT)
    return value


def read_observations(instant, kernels):
    try:
        value = decode(protected_file(EXPORT, 0, MAX_BYTES))
        validate(value, HOST_SECURITY_EXPORT)
        if not timedelta(0) <= instant - timestamp(value["observed_at"]) < MAX_OBSERVATION_AGE:
            return empty("stale")
    except FileNotFoundError:
        return empty("not_available")
    except (OSError, ValueError, RecursionError):
        return empty("error")
    measured = value.pop("local_kernel_build_id", None)
    if not (value.get("kernel_build_verified") and measured is not None and
            value["running_kernel_release"] == os.uname().release and
            kernels["running"] in (None, value["running_kernel_release"]) and
            measured == kernel_evidence.running_build_id()):
        value["running_kernel_source"] = None
        value["kernel_build_verified"] = False
        if value["running_kernel_release"] != kernels["running"]:
            value["running_kernel_release"] = None
        if value["status"] == "ok":
            value["status"] = "partial"
    return value


def populate_modules(report, options, instant):
    from .fleet import export_record
    from .fleet_contract import MAX_ROWS, record, section

    modules = report["modules"]
    data = report["host_security"]
    snapshot = report["inventory"]["docker"]["snapshot"] or {}
    current_aliases = {row["alias"] for row in snapshot.get("containers", []) if row["state"] == "populated_cgroup"
                       and timedelta(0) <= timestamp(now()) - timestamp(snapshot["observed_at"]) < timedelta(minutes=20)}
    try:
        publications = decode(protected_file(DEPLOYMENT_PORTS, 0, MAX_BYTES))
        validate(publications, PUBLICATIONS)
        if current_aliases and timedelta(0) <= instant - timestamp(publications["observed_at"]) < timedelta(minutes=20):
            entries = [row for row in publications["entries"] if row["container"] in current_aliases]
            keys = {tuple(row[key] for key in ("container", "port", "target_port", "family", "protocol", "binding"))
                    for row in entries}
            if len(keys) == len(entries):
                data["docker_publications"] = {**publications, "entries": entries}
    except (OSError, ValueError, RecursionError):
        pass
    ssh = data["ssh"] or {}
    hardening = {"ssh_password_login": ssh.get("password"),
                 "ssh_root_login": None if ssh.get("root") is None else ssh["root"] != "no"}
    for key, field in (("firewall_input", "input_policies"), ("forward_policy", "forward_policies")):
        policies = [row[field] for row in data["firewall"]]
        if len(policies) == 2 and policies[0] == policies[1] and len(policies[0]) == 1:
            hardening[key] = policies[0][0]
    if data["observed_at"] and modules["hardening"]["status"] == "not_configured":
        modules["hardening"] = section([record("hardening", "host", "partial", "collector",
                                                at=data["observed_at"], values=hardening)])
    if modules["ports"]["status"] == "not_configured":
        surface = report["surface"]
        rows = {(row["protocol"], row["family"], row["port"], row["binding"]) for row in surface["listeners"]
                if row["protocol"] in ("tcp", "udp")}
        aliases = {"loopback": "loopback", "specific": "restricted", "wildcard": "all"}
        published = {(row["protocol"], row["family"], row["port"]) for row in data["nat"]}
        docker_ports = {(row["protocol"], row["family"], row["port"])
                        for row in (data["docker_publications"] or {}).get("entries", [])}
        projected = [
            record("ports", f"{family}-{protocol}-{port}-{binding}", "partial", "kernel",
                   at=surface["observed_at"], values={"protocol": protocol, "family": family, "port": port,
                                                     "binding": aliases[binding],
                                                     "docker_published": True if (protocol, family, port) in docker_ports else None})
            for protocol, family, port, binding in sorted(rows, key=lambda row: (
                row[:3] not in published, row[3] == "loopback", row
            ))
        ]
        modules["ports"] = section(projected[:MAX_ROWS], omitted=max(0, len(projected) - MAX_ROWS),
                                   status=None if surface["observed_at"] else "not_available")
    configured = options["exports"].get("docker_containers", {})
    aliases = sorted(current_aliases - configured.keys())
    if aliases:
        rows = [export_record("docker_containers", alias, {"uid": 0, "expected": {}}, instant)
                for alias in aliases]
        selected = [*modules["docker_containers"]["records"], *rows]
        modules["docker_containers"] = section(selected[:MAX_ROWS], omitted=max(0, len(selected) - MAX_ROWS))
    backup = next((row for row in report["monitoring"]["timers"] if row["alias"] == "backup"), None)
    if backup and backup["job_matches"] and modules["backups"]["status"] == "not_configured":
        outcome = ("success" if backup["job_result"] == "success" and backup["job_exit_status"] == 0
                   and backup["job_finished_at"] else "failed" if backup["job_result"] not in (None, "success", "skipped")
                   else None)
        modules["backups"] = section([record("backups", "backup", "partial", "systemd", at=backup["observed_at"],
                                             values={"outcome": outcome, "last_success_at": backup["last_success_at"]})])
    certificate_rows = modules["certificates"]["records"]
    used = {row["alias"] for row in certificate_rows}
    if data["local_certificates"]:
        modules["certificates"] = section([*certificate_rows, *[
            record("certificates", row["alias"], "partial" if row["expires_at"] else "not_available", "collector",
                   at=data["observed_at"], values={"expires_at": row["expires_at"]})
            for row in data["local_certificates"] if row["alias"] not in used
        ]], omitted=modules["certificates"]["omitted"])


def main():
    from .fleet import load_options

    parser = SafeParser(prog="mocu-fleet-host-security")
    parser.add_argument("--options", type=Path, required=True)
    args = parser.parse_args()
    try:
        options = load_options(args.options.absolute())
        if os.geteuid() != 0 or not options["host_security"]:
            raise ValueError("producer_not_enabled")
        atomic_write(EXPORT, encode(sample(options["monitoring"])), mode=0o640)
        return 0
    except (OSError, ValueError, RecursionError):
        print("host_security_observation_unavailable")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
