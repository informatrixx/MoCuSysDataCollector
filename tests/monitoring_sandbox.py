"""Reproduce the two scheduled Debian sandbox reports without an SMTP handoff."""
import os
import subprocess
import sys
import time
from email import policy
from email.parser import BytesParser
from pathlib import Path
from tempfile import TemporaryDirectory

from mocu_sysdata.contracts import decode, encode
from mocu_sysdata.fleet_contract import validate_report
from mocu_sysdata.fleet_transport import send_pending
from mocu_sysdata.mail import atomic_write

PROJECT = Path(__file__).resolve().parents[1]
PYTHON = "/usr/bin/python3"


def exercise(root):
    root.chmod(0o755)
    output = root / "reports"
    output.mkdir(mode=0o700)
    os.chown(output, 65534, 65534)
    sender = root / "signer"
    sender.mkdir(mode=0o700)
    prefix = f"mocu-native-sandbox-{os.getpid()}"
    job = prefix + "-job"
    units = []

    def call(*args, **kwargs):
        return subprocess.run(args, cwd=PROJECT, check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=40, **kwargs).stdout

    def gpg(*args, data=b""):
        return call("/usr/bin/gpg", "--no-options", "--homedir", str(sender), "--batch", "--pinentry-mode",
                    "loopback", "--passphrase", "", *args, input=data)

    def fingerprint(name):
        return next(line.split(b":")[9].decode() for line in gpg("--with-colons", "--list-keys", name).splitlines()
                    if line.startswith(b"fpr:"))

    def schedule(unit, delay, *args, repeat=False, properties=()):
        command = ["systemd-run", "--quiet", f"--unit={unit}", f"--on-active={delay}s", "--timer-property=AccuracySec=100ms"]
        if repeat:
            command.append("--on-calendar=*-*-* 00:00:00 UTC")
        for value in properties:
            command.extend(["-p", value])
        call(*command, *args)
        units.append(unit)

    def bix(label, *args, data=b"", success=True):
        command = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect", f"--unit={prefix}-{label}",
                   "--setenv", f"PATH={os.environ['PATH']}", "-p", f"WorkingDirectory={PROJECT}",
                   "-p", "RestrictAddressFamilies=AF_NETLINK", "-p", "NoNewPrivileges=yes", PYTHON, "-B", "-m",
                   "mocu_sysdata.bix_receiver", "--keys", str(root / "bix-keys"), *args]
        result = subprocess.run(command, input=data, capture_output=True, timeout=40)
        assert (result.returncode == 0) == success
        return result.stdout

    def receive(*args):
        return call(PYTHON, "-B", "-m", "mocu_sysdata.fleet_receiver", "--config", str(root / "receiver.json"),
                    "--state", str(root / "history"), *args)

    try:
        gpg("--quick-generate-key", "Local sandbox signer", "ed25519", "sign", "0")
        signing_key = fingerprint("Local sandbox signer")
        gpg("--import", data=bix("create", "setup"))
        recipient = fingerprint("MoCuSysDataCollector Bix")
        cert = root / "signer.asc"
        atomic_write(cert, gpg("--armor", "--export", signing_key))

        base = decode((PROJECT / "examples/config.sandbox.json").read_bytes())
        base.update(filesystems={"system": "/"}, apt_codenames=["trixie", "trixie-security"])
        opts = decode((PROJECT / "examples/fleet.monitoring.options.json").read_bytes())
        opts.update(sample_seconds=1, interfaces={"loop": "lo"}, exports={})
        opts["monitoring"].update(
            services={"journal": {"unit": "systemd-journald.service", "socket": None}},
            mounts={"system": {"path": "/", "filesystem": None},
                    "missing": {"path": str(root / "missing-mount"), "filesystem": "ext4"}},
            timers={"job": {"unit": job + ".timer", "job": job + ".service", "success": None}},
            cron={"cron-pilot": {"kind": "system"}},
        )
        atomic_write(root / "fixture.crontab", b"CRON_CANARY=synthetic-secret\n"
                     b"15 3 * * Mon synthetic-user /private/fixture-command%synthetic-input\n", mode=0o644)
        atomic_write(root / "base.json", encode(base), mode=0o644)
        atomic_write(root / "options.json", encode(opts), mode=0o644)
        config = decode((PROJECT / "examples/fleet.monitoring.receiver.json").read_bytes())
        config.update(gpg_home=str(root / "bix-keys"), notify_sandbox=True)
        host = config["hosts"]["pilot-01"]
        host.update(signer=signing_key, monitoring={
            "roles": ["sandbox"], "services": {"journal": {"mode": "required"}},
            "timers": {"job": {"interval_seconds": 86400}},
            "mounts": {"system": {"min_available_bytes": 1}, "missing": {}}, "interfaces": {"loop": {"carrier": True}},
        })
        atomic_write(root / "receiver.json", encode(config))
        schedule(job, 1, "/usr/bin/false", repeat=True)
        script = (
            'set -eu; /usr/bin/python3 -B -m mocu_sysdata.fleet sample --options "$1" --state "$3"; '
            'exec /usr/bin/python3 -B -m mocu_sysdata.fleet collect --options "$1" --config "$2" --state "$3" --output "$4"'
        )
        paths = []
        for index, delay in enumerate((3, 13), 1):
            path = output / f"report-{index}.json"
            paths.append(path)
            schedule(prefix + f"-collect-{index}", delay, "/bin/sh", "-c", script, "sandbox",
                     str(root / "options.json"), str(root / "base.json"), str(output / "samples"), str(path),
                     properties=("User=nobody", f"WorkingDirectory={PROJECT}", "ProtectSystem=strict",
                                 f"ReadWritePaths={output}", "RestrictAddressFamilies=AF_UNIX",
                                 "InaccessiblePaths=/etc/apt -/run/docker.sock -/var/spool/cron",
                                 f"BindReadOnlyPaths={root / 'fixture.crontab'}:/etc/crontab",
                                 "PrivateTmp=yes", "NoNewPrivileges=yes"))
        transport = {"host_id": "pilot-01", "sender": host["sender"], "recipient": config["recipient"],
                     "signer": signing_key, "encryption_key": recipient, "gpg_home": str(sender)}
        steps = ("ingest", "--config", str(root / "receiver.json"), "--state", str(root / "history"),
                 "--host", "pilot-01", "--signer-cert", str(cert))
        history = []
        deadline = time.monotonic() + 85
        for index, path in enumerate(paths, 1):
            while not path.is_file() and time.monotonic() < deadline:
                time.sleep(0.25)
            assert path.is_file(), f"scheduled_report_missing_{index}"
            raw_report = path.read_bytes()
            report = decode(raw_report)
            validate_report(report)
            assert report["environment"] == "sandbox" and report["inventory"]["packages"]["count"] > 0
            observations = report["monitoring"]
            cron, = observations["cron"]
            assert cron["status"] == "ok" and cron["schedules"] == ["15 3 * * 1"]
            assert all(value not in raw_report for value in (b"CRON_CANARY", b"synthetic-secret", b"synthetic-user",
                                                             b"/private/", b"synthetic-input"))
            timer, = observations["timers"]
            assert timer["last_trigger_at"] and timer["job_result"] == "exit_code" and timer["last_success_at"] is None, timer
            assert next(row for row in observations["mounts"] if row["alias"] == "missing")["present"] is False
            messages = []

            def local_handoff(mime, _config):
                messages.append(mime)
                return True

            assert send_pending(transport, root / "queue", report, submit_mail=local_handoff)
            raw, = messages
            message = BytesParser(policy=policy.default).parsebytes(raw)
            part, = message.iter_attachments()
            assert part.get_filename() == "linux-status-v3.json.pgp"
            cipher = part.get_payload(decode=True)
            changed = cipher[:-5] + bytes([cipher[-5] ^ 4]) + cipher[-4:]
            bix(f"tamper-{index}", *steps, data=changed, success=False)
            assert bix(f"ingest-{index}", *steps, data=cipher) == b"report_received\n"
            assert bix(f"replay-{index}", *steps, data=cipher) == b"report_duplicate\n"
            assert receive("--route-result", "ok", "route-status") == b"route_evidence_recorded\n"
            status = decode(receive("monitor"))
            assert status["hosts"][0]["last_valid_report_at"] == report["collected_at"]
            assert status["hosts"][0]["cron"] == [cron]
            events = {entry["code"] for entry in status["events"]}
            if index == 1:
                assert {"timer_failure", "mount_missing", "tracker_gap"} <= events, events
            else:
                assert not events, events
                assert observations["system"]["boot_changed"] is False and observations["system"]["samples"] >= 2
            history.append(report)
            print(f"scheduled_sandbox_run_{index}_ok", flush=True)
        assert history[0]["report_id"] != history[1]["report_id"] and history[0]["collected_at"] < history[1]["collected_at"]
        receive("--route-result", "error", "route-status")
        assert [event["code"] for event in decode(receive("monitor"))["events"]] == ["route_gap"]
        print("route_failure_is_one_incident_ok")
    finally:
        for unit in units:
            subprocess.run(["systemctl", "stop", unit + ".timer", unit + ".service"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            subprocess.run(["systemctl", "reset-failed", unit + ".service"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        subprocess.run(["/usr/bin/gpgconf", "--homedir", str(sender), "--kill", "gpg-agent"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10)


if __name__ == "__main__":
    if sys.argv[1:] != ["--sandbox"] or os.geteuid() != 0:
        sys.exit("Run this only on a Debian 13 systemd sandbox with --sandbox as root.")
    with TemporaryDirectory(prefix="mocu-monitor-sandbox-", dir="/run") as temp:
        exercise(Path(temp))
