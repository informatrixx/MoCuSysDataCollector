"""Dedicated outbound and inbound OpenPGP processing for fleet v2."""
import base64
import fcntl
import hashlib
import os
import re
import stat
import subprocess
import sys
from datetime import timedelta
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import format_datetime
from pathlib import Path

from .contracts import ALIAS, EMAIL, SafeParser, decode, encode, fields, matches, now, path_value, protected_file, timestamp
from .fleet_contract import FINGERPRINT, MAX_REPORT, validate_report
from .mail import atomic_write, state_directory, SUBJECT, UUID_PATTERN

MAX_MIME = 128 * 1024
MAX_CIPHER = MAX_REPORT + 8192
MAX_QUEUE_BYTES = 640 * 1024
ATTACHMENT = "linux-status-v2.json.pgp"


def fingerprint(value):
    return matches(value, FINGERPRINT["pattern"])


def private_config(path):
    uid = path.lstat().st_uid
    if uid not in (0, os.geteuid()) or path.lstat().st_mode & 0o007:
        raise ValueError("private_config")
    return decode(protected_file(path.absolute(), uid))


def gpg(home, arguments, payload, limit):
    details = Path(path_value(home)).lstat()
    if not stat.S_ISDIR(details.st_mode) or details.st_uid != os.geteuid() or details.st_mode & 0o077:
        raise ValueError("keyring_permissions")
    result = subprocess.run(
        ["/usr/bin/gpg", "--no-options", "--homedir", home, "--batch", "--no-tty", "--no-auto-key-retrieve",
         "--no-auto-key-import", "--status-fd", "2", "--max-output", str(limit), *arguments],
        input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=12,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
    )
    if result.returncode or len(result.stdout) > limit:
        raise ValueError("crypto_failed")
    statuses = [line.split()[1:] for line in result.stderr.splitlines() if line.startswith(b"[GNUPG:] ")]
    return result.stdout, statuses


def encrypt(report, config):
    validate_report(report)
    payload = encode(report)
    if len(payload) > MAX_REPORT:
        raise ValueError("report_budget")
    data, _ = gpg(config["gpg_home"], [
        "--trust-model", "always", "--compress-algo", "none", "--throw-keyids",
        "--local-user", config["signer"], "--recipient", config["encryption_key"], "--sign", "--encrypt",
    ], payload, MAX_CIPHER)
    return data


def encrypted_message(report, config):
    if report["host_id"] != config["host_id"]:
        raise ValueError("host_binding")
    data = encrypt(report, config)
    message = EmailMessage(policy=policy.SMTP)
    message["From"] = config["sender"]
    message["To"] = config["recipient"]
    message["Subject"] = SUBJECT + report["host_id"]
    message["Date"] = format_datetime(timestamp(report["collected_at"]))
    message["Message-ID"] = f"<{report['report_id']}@{config['sender'].split('@')[1]}>"
    message.set_content("MoCuSysDataCollector v2\n", charset="us-ascii")
    message.add_attachment(data, maintype="application", subtype="octet-stream", filename=ATTACHMENT)
    raw = message.as_bytes()
    if len(raw) > MAX_MIME:
        raise ValueError("mime_budget")
    return raw


def unpack(raw, home, recipient, hosts):
    if len(raw) > MAX_MIME:
        raise ValueError("message_budget")
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
        parts = list(message.iter_parts())
        if message.defects or str(message["To"]).casefold() != recipient.casefold() or (
            len(parts) != 2 or parts[0].get_content_type() != "text/plain"
        ):
            raise ValueError("message_shape")
        part = parts[1]
        encrypted = part.get_payload(decode=True)
        if part.get_filename() != ATTACHMENT or part.get_content_type() != "application/octet-stream" or (
            not isinstance(encrypted, bytes) or len(encrypted) > MAX_CIPHER or part.defects
        ):
            raise ValueError("message_attachment")
    except (TypeError, AttributeError) as error:
        raise ValueError("message_shape") from error
    plaintext, statuses = gpg(home, ["--decrypt"], encrypted, MAX_REPORT)
    names = {status[0] for status in statuses if status}
    valid = [status for status in statuses if len(status) >= 11 and status[0] == b"VALIDSIG"]
    if len(valid) != 1 or b"DECRYPTION_OKAY" not in names or names & {
        b"BADSIG", b"ERRSIG", b"REVKEYSIG", b"EXPSIG", b"EXPKEYSIG", b"NO_PUBKEY", b"BADMDC",
    }:
        raise ValueError("invalid_signature")
    report = decode(plaintext)
    validate_report(report)
    host = hosts.get(report["host_id"])
    if host is None or valid[0][-1].decode("ascii") != host["signer"] or (
        str(message["From"]).casefold() != host["sender"].casefold()
        or str(message["Subject"]) != SUBJECT + report["host_id"]
    ):
        raise ValueError("unknown_source")
    return report


def config_for(config):
    fields(config, ("host_id", "sender", "recipient", "signer", "encryption_key", "gpg_home", "smtp_file",
                    "collector_uid"))
    if not matches(config["host_id"], ALIAS):
        raise ValueError("host_id")
    for key in ("sender", "recipient"):
        if not matches(config[key], EMAIL):
            raise ValueError("address")
    for key in ("signer", "encryption_key"):
        if not fingerprint(config[key]):
            raise ValueError("fingerprint")
    for key in ("gpg_home", "smtp_file"):
        path_value(config[key])
    if type(config["collector_uid"]) is not int or not 0 <= config["collector_uid"] < 2**32 - 1:
        raise ValueError("uid")
    return config


def submit(message, config):
    path = Path(config["smtp_file"])
    uid = path.lstat().st_uid
    if uid not in (0, os.geteuid()) or path.lstat().st_mode & 0o007:
        raise ValueError("smtp_profile_permissions")
    protected_file(path, uid, read=False)
    result = subprocess.run(
        ["/usr/bin/msmtp", f"--file={path}", "--account=collector", "--tls=on", "--tls-certcheck=on",
         "--auth=on", "--domain=localhost", "--timeout=15", "--read-envelope-from", "--", config["recipient"]],
        input=message, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=25,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
    )
    return result.returncode == 0


def read_queue(directory, route, instant):
    empty_state = {"route": route, "last": None, "pending": []}
    try:
        state = decode(protected_file((directory / "queue.json").absolute(), os.geteuid(), MAX_QUEUE_BYTES))
    except FileNotFoundError:
        return empty_state
    fields(state, ("route", "last", "pending"))
    if state["route"] != route:
        return empty_state
    if state["last"] is not None and not matches(state["last"], UUID_PATTERN):
        raise ValueError("queue_id")
    entries = state["pending"]
    if not isinstance(entries, list) or len(entries) > 3:
        raise ValueError("queue_limit")
    pending = []
    for entry in entries:
        fields(entry, ("id", "at", "tries", "mime"))
        stamp = timestamp(entry["at"])
        if not matches(entry["id"], UUID_PATTERN) or type(entry["tries"]) is not int or not 0 <= entry["tries"] <= 3:
            raise ValueError("queue_entry")
        if entry["tries"] < 3 and timedelta(0) <= instant - stamp < timedelta(hours=72):
            raw = base64.b64decode(entry["mime"], validate=True)
            if len(raw) > MAX_MIME:
                raise ValueError("queue_message")
            pending.append(entry)
    state["pending"] = pending
    return state


def send_pending(config, directory, report=None, submit_mail=submit):
    state_directory(directory)
    with os.fdopen(os.open(directory / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "rb+") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        instant = timestamp(now())
        route = hashlib.sha256(encode([config[key] for key in (
            "host_id", "sender", "recipient", "signer", "encryption_key",
        )])).hexdigest()
        state = read_queue(directory, route, instant)
        pending = state["pending"]
        if report is not None and report["report_id"] != state["last"] and (
            timedelta(0) <= instant - timestamp(report["collected_at"]) < timedelta(hours=72)
        ):
            raw = encrypted_message(report, config)
            if len(pending) == 3:
                pending.pop(0)
                print("encrypted_queue_overflow", file=sys.stderr)
            pending.append({"id": report["report_id"], "at": report["collected_at"], "tries": 0,
                            "mime": base64.b64encode(raw).decode("ascii")})
            state["last"] = report["report_id"]
        path = directory / "queue.json"
        atomic_write(path, encode(state))
        accepted = True
        for row in list(pending):
            row["tries"] += 1
            atomic_write(path, encode(state))
            try:
                handed_off = submit_mail(base64.b64decode(row["mime"]), config)
            except (OSError, ValueError, subprocess.SubprocessError):
                handed_off = False
            if handed_off or row["tries"] >= 3:
                pending.remove(row)
            atomic_write(path, encode(state))
            print("encrypted_handoff_accepted" if handed_off else "encrypted_handoff_failed", file=sys.stderr)
            accepted &= handed_off
        return accepted


def main():
    parser = SafeParser(prog="mocu-fleet-transport")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--send", action="store_true", required=True)
    args = parser.parse_args()
    try:
        config = config_for(private_config(args.config))
        try:
            raw = protected_file(args.report.absolute(), config["collector_uid"], MAX_REPORT)
            report = decode(raw)
            validate_report(report)
        except FileNotFoundError:
            report = None
        return 0 if send_pending(config, args.state, report) else 1
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        print("fleet_transport_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
