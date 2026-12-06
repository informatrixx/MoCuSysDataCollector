"""Run two installed split-v3 timer/SMTP cycles on the local Debian test host."""
import os
import pwd
import shutil
import socket
import subprocess
import sys
import time
from email import policy
from email.parser import BytesParser
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlopen

from mocu_sysdata.contracts import decode, encode, now, timestamp
from mocu_sysdata.fleet_transport import INVENTORY_ATTACHMENT
from mocu_sysdata.host_security import empty as empty_host_security, samba_values
from mocu_sysdata.mail import SUBJECT, atomic_write

PROJECT = Path(__file__).resolve().parents[1]
PYTHON = "/usr/bin/python3"
UNIT_DIR = Path("/run/systemd/system")
SENDER = "collector@example.invalid"
RECIPIENT = "receiver@example.invalid"
CANARY = "fixture-secret-smtp-canary"
COLLECTOR = pwd.getpwnam("nobody")
TRANSPORT = pwd.getpwnam("daemon")


def call(*args, data=None, timeout=30):
    result = subprocess.run(args, cwd=PROJECT, input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        # CLI failures expose fixed codes. Avoid printing service configuration.
        raise RuntimeError(f"{Path(args[0]).name} exit {result.returncode}: {result.stderr[:4096]!r}")
    return result.stdout


def port():
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[1]


def wait_for(predicate, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if result := predicate():
            return result
        time.sleep(0.25)
    raise RuntimeError("sandbox_wait_expired")


def exercise(root):
    root.chmod(0o755)
    prefix = f"mocu-issue4-fixture-{os.getpid()}"
    collect = prefix + "-collect"
    transport = prefix + "-transport"
    units = []
    assert COLLECTOR.pw_uid != TRANSPORT.pw_uid
    gpg_home = root / "signer"
    for path, owner, mode in (
        (gpg_home, TRANSPORT, 0o700), (root / "queue-state", TRANSPORT, 0o700), (root / "feedback", TRANSPORT, 0o755),
        (root / "spool", COLLECTOR, 0o750), (root / "state", COLLECTOR, 0o700), (root / "mount-export", COLLECTOR, 0o750),
    ):
        path.mkdir(mode=mode)
        os.chown(path, owner.pw_uid, owner.pw_gid)
    outbox = root / "spool/outbox.json"
    readonly = root / "readonly"
    readonly.mkdir()
    mounted = False
    smtp = None

    def gpg(*args, data=None):
        return call("/usr/sbin/runuser", "-u", TRANSPORT.pw_name, "--", "/usr/bin/gpg", "--no-options", "--homedir",
                    str(gpg_home), "--batch", "--pinentry-mode", "loopback", "--passphrase", "", *args, data=data)

    def fingerprint(name):
        return next(line.split(b":")[9].decode() for line in gpg("--with-colons", "--list-keys", name).splitlines()
                    if line.startswith(b"fpr:"))

    def bix(*args, data=None):
        return call(PYTHON, "-B", "-m", "mocu_sysdata.bix_receiver", "--keys", str(root / "bix-keys"), *args, data=data)

    def install(name, template, command=None, writable=None, delay=None, probe=None, bind=None):
        if template:
            source = (PROJECT / "systemd" / template).read_text()
            source = source.replace("User=mocu-sysdata", f"User={COLLECTOR.pw_name}")
            source = source.replace("User=mocu-transport", f"User={TRANSPORT.pw_name}")
            source = source.replace("Group=mocu-fleet-report", "Group=nogroup").replace("Group=mocu-transport", "Group=daemon")
            source = source.replace("SupplementaryGroups=mocu-fleet-report", "SupplementaryGroups=nogroup")
            source = source.replace("WorkingDirectory=/opt/mocu-sysdata-collector", f"WorkingDirectory={PROJECT}")
            output = []
            for line in source.splitlines():
                if line.startswith(("RuntimeDirectory", "StateDirectory")):
                    continue
                if line.startswith("ExecStart="):
                    line = "ExecStart=" + command
                output.append(line)
            output.append(f"ReadWritePaths={writable}")
            if probe is not None:
                output.append(f"ExecStartPre={probe}")
            if bind is not None:
                output.append(f"BindReadOnlyPaths={bind}")
            text = "\n".join(output) + "\n"
        else:
            text = f"[Timer]\nOnActiveSec={delay}s\nOnUnitInactiveSec=12s\nAccuracySec=100ms\n"
        path = UNIT_DIR / name
        path.write_text(text)
        units.append(path)

    try:
        # The mount and the services are disposable and confined to this fixture.
        call("/usr/bin/mount", "-t", "tmpfs", "-o", "ro,nosuid,nodev,noexec,size=1m", "fixture", str(readonly))
        mounted = True
        key = root / "smtp.key"
        cert = root / "smtp.crt"
        call("/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(cert))
        smtp_port, ui_port = port(), port()
        auth = root / "auth"
        atomic_write(auth, f"fixture:{CANARY}\n".encode())
        smtp = subprocess.Popen(
            [shutil.which("mailpit"), "--disable-version-check", "--quiet", "--smtp-disable-rdns",
             "--smtp", f"127.0.0.1:{smtp_port}", "--listen", f"127.0.0.1:{ui_port}", "--smtp-tls-cert", str(cert),
             "--smtp-tls-key", str(key), "--smtp-require-starttls", "--smtp-auth-file", str(auth)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        def api(suffix):
            with urlopen(f"http://127.0.0.1:{ui_port}/api/v1/{suffix}", timeout=3) as response:
                return response.read()

        gpg("--quick-generate-key", "Local fixture signer", "ed25519", "sign", "0")
        signing_key = fingerprint("Local fixture signer")
        gpg("--import", data=bix("setup"))
        encryption_key = fingerprint("MoCuSysDataCollector Bix")
        signer_cert = root / "signer.asc"
        atomic_write(signer_cert, gpg("--armor", "--export", signing_key))

        base = decode((PROJECT / "examples/config.sandbox.json").read_bytes())
        suite = "trixie" if "VERSION_ID=\"13\"" in Path("/etc/os-release").read_text() else "bookworm"
        base.update(apt_codenames=[suite, suite + "-updates", suite + "-security"], filesystems={"system": "/"})
        atomic_write(root / "base.json", encode(base), mode=0o644)
        options = {"sample_seconds": 1, "system": True, "interfaces": {"loop": "lo"}, "services": {}, "exports": {},
                   "installed_packages": True, "debian_archive_view": True, "split_inventory": True,
                   "security_inventory": True, "host_security": True,
                   "monitoring": {"services": {}, "timers": {}, "mounts": {
                       "system": {"path": "/", "filesystem": None},
                       "readonly": {"path": str(readonly), "filesystem": "tmpfs"},
                   }, "host_mount_export": {"path": str(root / "mount-export/host.json"), "uid": COLLECTOR.pw_uid}}}
        atomic_write(root / "options.json", encode(options), mode=0o644)
        call("/usr/sbin/runuser", "-u", COLLECTOR.pw_name, "--", PYTHON, "-B", "-m", "mocu_sysdata.mount_observer",
             "--options", str(root / "options.json"))
        for path, data in (
            (root / "smtp.conf", (f"account collector\nhost 127.0.0.1\nport {smtp_port}\nfrom {SENDER}\n"
                                  f"auth plain\nuser fixture\npassword {CANARY}\ntls on\ntls_starttls on\n"
                                  f"tls_trust_file {cert}\n").encode()),
            (root / "transport.json", encode({"host_id": "pilot-01", "sender": SENDER, "recipient": RECIPIENT,
                "signer": signing_key, "encryption_key": encryption_key, "gpg_home": str(gpg_home),
                "smtp_file": str(root / "smtp.conf"), "collector_uid": COLLECTOR.pw_uid, "require_split": True})),
        ):
            atomic_write(path, data, mode=0o600)
            os.chown(path, TRANSPORT.pw_uid, TRANSPORT.pw_gid)
        receiver = {"recipient": RECIPIENT, "gpg_home": str(root / "bix-keys"), "retention_days": 14,
                    "notify_sandbox": True,
                    "hosts": {"pilot-01": {"sender": SENDER, "signer": signing_key, "require_split": True,
                        "environment": "sandbox", "expected_interval_seconds": 86400, "backup_max_age_seconds": 86400,
                        "monitoring": {"pilot_profile": "debian-docker-v1", "mounts": {"system": {}, "readonly": {}}}}}}
        atomic_write(root / "receiver.json", encode(receiver))
        role_probe = root / "role-probe.py"
        atomic_write(role_probe, b"""import os
import sys
for path in sys.argv[1:]:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except PermissionError:
        continue
    os.close(descriptor)
    raise SystemExit("fixture_collector_can_open_transport_file")
print("fixture_transport_files_denied")
""", mode=0o644)
        private_keys = sorted((gpg_home / "private-keys-v1.d").glob("*.key"))
        assert private_keys
        probe_inputs = [root / "smtp.conf", root / "transport.json", *private_keys]
        assert all(path.is_file() for path in probe_inputs)
        probe = " ".join((PYTHON, str(role_probe), *(str(path) for path in probe_inputs)))
        feedback = root / "feedback/inventory-refresh.json"
        surface_dir = root / "fixture-surface"
        surface_dir.mkdir()
        security_dir = root / "fixture-host-security"
        security_dir.mkdir()
        safe = empty_host_security("partial")
        safe.update(observed_at=now(), samba=samba_values(
            f"[{CANARY}]\npath = {root}/{CANARY}\nguest ok = yes\nread only = no\n"
        ), services=[{"alias": "docker", "executable": "replaced"}])
        atomic_write(security_dir / "observations.json", encode(safe), mode=0o644)
        atomic_write(surface_dir / "surface.json", encode({
            "status": "complete", "scope": "host_network_namespace", "observed_count": 1,
            "observed_at": now(), "ownership_status": "complete", "ipv4_forwarding": False, "ipv6_forwarding": False,
            "listeners": [{"alias": "socket-fixture", "protocol": "tcp", "family": "ipv4", "port": 12345,
                           "binding": "loopback", "ownership": "observed",
                           "owners": [{"alias": "service-fixture", "container": None, "executable": "replaced",
                                       "package": CANARY, "arch": "amd64"}]}],
        }), mode=0o644)
        install(collect + ".service", "mocu-fleet-collect.service",
                f"{PYTHON} -B -m mocu_sysdata.fleet collect --config {root}/base.json --options {root}/options.json "
                f"--state {root}/state --output {outbox} --inventory-refresh {feedback} "
                f"--transport-user {TRANSPORT.pw_name}", str(root / "spool"), probe=probe,
                bind=f"{surface_dir}:/run/mocu-fleet-surface {security_dir}:/run/mocu-fleet-host-security")
        install(transport + ".service", "mocu-fleet-transport.service",
                f"{PYTHON} -B -m mocu_sysdata.fleet_transport --config {root}/transport.json "
                f"--state {root}/queue-state/queue --report {outbox} --inventory-refresh {feedback} --send",
                f"{root}/queue-state {gpg_home} {feedback.parent}")
        install(collect + ".timer", None, delay=1)
        install(transport + ".timer", None, delay=7)
        call("/usr/bin/systemctl", "daemon-reload")
        call("/usr/bin/systemctl", "start", collect + ".timer", transport + ".timer")

        def received():
            messages = decode(api("messages"))["messages"]
            return messages if len(messages) >= 3 else None

        messages = wait_for(received, 45)
        call("/usr/bin/systemctl", "stop", collect + ".timer", transport + ".timer")
        counts = {"operations": 0, "inventory": 0}
        from mocu_sysdata.fleet_receiver import config_for, database, timeline

        state = root / "receiver-db"
        ingest = ("ingest", "--host", "pilot-01", "--config", str(root / "receiver.json"),
                  "--state", str(state), "--signer-cert", str(signer_cert))
        for message in reversed(messages):
            raw = api(f"message/{message['ID']}/raw")
            headers = raw.split(b"\r\n\r\n", 1)[0]
            assert CANARY.encode() not in raw and str(root).encode() not in headers
            parsed = BytesParser(policy=policy.default).parsebytes(raw)
            assert str(parsed["Subject"]) == SUBJECT + "pilot-01"
            assert str(parsed["From"]) == SENDER and str(parsed["To"]) == RECIPIENT
            assert parsed.get_all("Received") and "localhost" in " ".join(parsed.get_all("Received"))
            assert "Bcc" not in parsed and "Sender" not in parsed
            part, = parsed.iter_attachments()
            assert part.get_filename() == INVENTORY_ATTACHMENT
            cipher = part.get_payload(decode=True)
            assert bix(*ingest, data=cipher) == b"report_received\n"
            assert bix(*ingest, data=cipher) == b"report_duplicate\n"
        with database(state) as db:
            for table, kind in (("reports", "operations"), ("inventory_snapshots", "inventory")):
                retained = db.execute(f"SELECT json FROM {table}").fetchall()
                counts[kind] = len(retained)
                assert all(CANARY.encode() not in payload and str(root).encode() not in payload for (payload,) in retained)
            settings = config_for(receiver)["hosts"]["pilot-01"]
            reports = timeline(db, "pilot-01", timestamp(now()), settings, 3)
        assert counts == {"operations": 2, "inventory": 1}, counts
        assert all(report["inventory_reference_status"] == "available" for report in reports)
        assert all(report["surface"]["listeners"][0]["owners"][0]["package"] is None for report in reports)
        assessment = decode(call(
            PYTHON, "-B", "-m", "mocu_sysdata.fleet_receiver", "--config", str(root / "receiver.json"),
            "--state", str(state), "--host", "pilot-01", "security",
        ))
        listener = assessment["hosts"][0]["surface"]["listeners"][0]
        assert listener["binding"] == "loopback" and listener["external_reachability"] == "unknown"
        assert listener["owners"][0]["affected_runtime"] == "unknown"
        assert assessment["hosts"][0]["configuration_findings"] == [
            {"kind": "samba_guest_writable_configured", "count": 1},
            {"kind": "running_executable_replaced", "alias": "docker"},
        ]
        assert all(report["inventory"]["packages"]["count"] > 0 for report in reports)
        assert all(report["monitoring"]["system"]["daily_coverage"] == "insufficient" for report in reports)
        assert reports[0]["delivery"]["inventory_id"] == reports[1]["delivery"]["inventory_id"]
        scopes = reports[0]["monitoring"]
        local = {row["alias"]: row for row in scopes["mounts"]}
        host = {row["alias"]: row for row in scopes["host_mounts"]}
        assert local["system"]["read_only"] is True and host["system"]["read_only"] is False
        assert host["readonly"]["read_only"] is True and host["readonly"]["measurement_scope"] == "host"
        logs = call("/usr/bin/journalctl", "--unit", collect + ".service", "--unit", transport + ".service",
                    "--output=cat", "--no-pager")
        assert logs.count(b"fixture_transport_files_denied") >= 2
        assert CANARY.encode() not in logs and b"PRIVATE KEY BLOCK" not in logs
        assert CANARY.encode() not in outbox.read_bytes()
        assert CANARY.encode() not in (root / "queue-state/queue/queue.json").read_bytes()
        print("installed timer cycles=2 authenticated SMTP deliveries=3 Bix validated=3 duplicates rejected=3")
        print("separate service accounts verified; credential reads denied and canary absent in history and diagnostics")
        print("mount cases verified: host RW / collector RO; dedicated host RO")
    finally:
        if units:
            subprocess.run(["/usr/bin/systemctl", "stop", *[path.name for path in units]], capture_output=True, timeout=20)
            for path in units:
                path.unlink(missing_ok=True)
            subprocess.run(["/usr/bin/systemctl", "daemon-reload"], capture_output=True, timeout=20)
        if smtp is not None:
            smtp.terminate()
            smtp.wait(timeout=10)
        subprocess.run(["/usr/sbin/runuser", "-u", TRANSPORT.pw_name, "--", "/usr/bin/gpgconf", "--homedir",
                        str(gpg_home), "--kill", "all"], capture_output=True, timeout=10)
        if mounted:
            call("/usr/bin/umount", str(readonly))


if __name__ == "__main__":
    if os.geteuid() != 0 or not UNIT_DIR.is_dir() or not shutil.which("mailpit"):
        sys.exit("requires a systemd Debian test host with root and Mailpit")
    with TemporaryDirectory(prefix="mocu-issue4-fixture-", dir="/run") as directory:
        exercise(Path(directory))
