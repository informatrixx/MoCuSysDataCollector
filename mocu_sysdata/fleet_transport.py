"""Dedicated outbound and inbound OpenPGP processing for fleet reports."""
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
from .fleet_contract import FINGERPRINT, report_limit, validate_report
from .inventory_contract import MAX_INVENTORY_REPORT
from .mail import atomic_write, state_directory, SUBJECT, UUID_PATTERN
from .report_delivery import MAX_OPERATIONS_REPORT, kind, read_bundle

MAX_MIME = 128 * 1024
MAX_INVENTORY_MIME = 3 * 1024 * 1024
MAX_OPERATIONS_MIME = 384 * 1024
MAX_OUTBOX = MAX_INVENTORY_REPORT + MAX_OPERATIONS_REPORT + 128
MAX_QUEUE_BYTES = 13 * 1024 * 1024
ATTACHMENT = "linux-status-v2.json.pgp"
INVENTORY_ATTACHMENT = "linux-status-v3.json.pgp"
CIPHER_OVERHEAD = 8192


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
    command = ["/usr/bin/gpg", "--no-options", "--homedir", home, "--batch", "--no-tty", "--no-auto-key-retrieve",
               "--no-auto-key-import", "--status-fd", "2", "--max-output", str(limit)]
    credentials = os.environ.get("CREDENTIALS_DIRECTORY")
    fds = ()
    try:
        if credentials:
            path = Path(path_value(credentials)) / "gpg-passphrase"
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            fds = (fd,)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or (
                info.st_mode & 0o037 or not 1 <= info.st_size <= 4096
            ):
                raise ValueError("gpg_credential_permissions")
            command.extend(["--pinentry-mode", "loopback", "--passphrase-fd", str(fd)])
        result = subprocess.run(
            [*command, *arguments], input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=12,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, pass_fds=fds,
        )
    finally:
        for fd in fds:
            os.close(fd)
    if result.returncode or len(result.stdout) > limit:
        raise ValueError("crypto_failed")
    statuses = [line.split()[1:] for line in result.stderr.splitlines() if line.startswith(b"[GNUPG:] ")]
    return result.stdout, statuses


def encrypt(report, config):
    validate_report(report)
    payload = encode(report)
    limit = report_limit(report["schema_version"], kind(report))
    if len(payload) > limit:
        raise ValueError("report_budget")
    data, _ = gpg(config["gpg_home"], [
        "--trust-model", "always", "--compress-algo", "none", "--throw-keyids",
        "--local-user", config["signer"], "--recipient", config["encryption_key"], "--sign", "--encrypt",
    ], payload, limit + CIPHER_OVERHEAD)
    return data


def encrypted_message(report, config):
    if report["host_id"] != config["host_id"]:
        raise ValueError("host_binding")
    data = encrypt(report, config)
    version = report["schema_version"]
    message = EmailMessage(policy=policy.SMTP)
    message["From"] = config["sender"]
    message["To"] = config["recipient"]
    message["Subject"] = SUBJECT + report["host_id"]
    message["Date"] = format_datetime(timestamp(report["collected_at"]))
    message["Message-ID"] = f"<{report['report_id']}@{config['sender'].split('@')[1]}>"
    message.set_content(f"MoCuSysDataCollector v{version}\n", charset="us-ascii")
    filename = INVENTORY_ATTACHMENT if version == 3 else ATTACHMENT
    message.add_attachment(data, maintype="application", subtype="octet-stream", filename=filename)
    raw = message.as_bytes()
    mime_limit = MAX_OPERATIONS_MIME if kind(report) == "operations" else (
        MAX_INVENTORY_MIME if version == 3 else MAX_MIME
    )
    if len(raw) > mime_limit:
        raise ValueError("mime_budget")
    return raw


def unpack(raw, home, recipient, hosts):
    if len(raw) > MAX_INVENTORY_MIME:
        raise ValueError("message_budget")
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
        parts = list(message.iter_parts())
        if message.defects or str(message["To"]).casefold() != recipient.casefold() or (
            len(parts) != 2 or parts[0].get_content_type() != "text/plain"
        ):
            raise ValueError("message_shape")
        part = parts[1]
        filename = part.get_filename()
        if filename not in (ATTACHMENT, INVENTORY_ATTACHMENT):
            raise ValueError("message_attachment")
        version = 3 if filename == INVENTORY_ATTACHMENT else 2
        limit = report_limit(version)
        if version == 2 and len(raw) > MAX_MIME:
            raise ValueError("message_budget")
        encrypted = part.get_payload(decode=True)
        if part.get_content_type() != "application/octet-stream" or (
            not isinstance(encrypted, bytes) or not 0 < len(encrypted) <= limit + CIPHER_OVERHEAD or part.defects
        ):
            raise ValueError("message_attachment")
    except (TypeError, AttributeError) as error:
        raise ValueError("message_shape") from error
    plaintext, statuses = gpg(home, ["--decrypt"], encrypted, limit)
    names = {status[0] for status in statuses if status}
    valid = [status for status in statuses if len(status) >= 11 and status[0] == b"VALIDSIG"]
    if len(valid) != 1 or b"DECRYPTION_OKAY" not in names or names & {
        b"BADSIG", b"ERRSIG", b"REVKEYSIG", b"EXPSIG", b"EXPKEYSIG", b"NO_PUBKEY", b"BADMDC",
    }:
        raise ValueError("invalid_signature")
    report = decode(plaintext)
    validate_report(report, len(plaintext))
    if kind(report) == "operations" and (
        len(raw) > MAX_OPERATIONS_MIME or len(encrypted) > MAX_OPERATIONS_REPORT + CIPHER_OVERHEAD
    ):
        raise ValueError("operations_mime_budget")
    if report["schema_version"] != version:
        raise ValueError("attachment_version_mismatch")
    host = hosts.get(report["host_id"])
    if host is None or valid[0][-1].decode("ascii") != host["signer"] or (
        str(message["From"]).casefold() != host["sender"].casefold()
        or str(message["Subject"]) != SUBJECT + report["host_id"]
    ):
        raise ValueError("unknown_source")
    return report


def config_for(config):
    if not isinstance(config, dict):
        raise ValueError("transport_config")
    config = {"require_split": False, **config}
    fields(config, ("host_id", "sender", "recipient", "signer", "encryption_key", "gpg_home", "smtp_file",
                    "collector_uid", "require_split"))
    if type(config["require_split"]) is not bool:
        raise ValueError("transport_split_policy")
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
    empty_state = {"route": route, "last": None, "snapshot": None, "pending": []}
    try:
        state = decode(protected_file((directory / "queue.json").absolute(), os.geteuid(), MAX_QUEUE_BYTES))
    except FileNotFoundError:
        return empty_state
    if not isinstance(state, dict):
        raise ValueError("queue_shape")
    state = {"snapshot": None, **state}
    fields(state, ("route", "last", "snapshot", "pending"))
    if state["route"] != route:
        return empty_state
    if any(value is not None and not matches(value, UUID_PATTERN) for value in (state["last"], state["snapshot"])):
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
            if len(raw) > MAX_INVENTORY_MIME:
                raise ValueError("queue_message")
            pending.append(entry)
    state["pending"] = pending
    return state


def send_pending(config, directory, report=None, submit_mail=submit):
    state_directory(directory)
    with os.fdopen(os.open(directory / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "rb+") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        instant = timestamp(now())
        route_binding = [config[key] for key in ("host_id", "sender", "recipient", "signer", "encryption_key")]
        if config.get("require_split"):
            route_binding.append("public-split-v1")
        route = hashlib.sha256(encode(route_binding)).hexdigest()
        state = read_queue(directory, route, instant)
        pending = state["pending"]
        documents = []
        if report is not None:
            if "operations" in report:
                operations, snapshot = read_bundle(report)
                if snapshot is not None:
                    documents.append(("snapshot", snapshot))
                documents.append(("last", operations))
            elif config.get("require_split"):
                raise ValueError("transport_split_required")
            else:
                documents.append(("last", report))
        accepted = True
        for marker, document in documents:
            if document["report_id"] == state[marker]:
                continue
            age = instant - timestamp(document["collected_at"])
            if not timedelta(0) <= age < timedelta(hours=72):
                if marker == "snapshot":
                    print("inventory_snapshot_requires_refresh", file=sys.stderr)
                    accepted = False
                continue
            if len(pending) == 3:
                print("encrypted_queue_full", file=sys.stderr)
                accepted = False
                break
            raw = encrypted_message(document, config)
            pending.append({"id": document["report_id"], "at": document["collected_at"], "tries": 0,
                            "mime": base64.b64encode(raw).decode("ascii")})
            state[marker] = document["report_id"]
        path = directory / "queue.json"
        payload = encode(state)
        if len(payload) > MAX_QUEUE_BYTES:
            raise ValueError("queue_budget")
        atomic_write(path, payload)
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
            raw = protected_file(args.report.absolute(), config["collector_uid"], MAX_OUTBOX)
            report = decode(raw)
            if isinstance(report, dict) and "operations" in report:
                read_bundle(report)
            else:
                validate_report(report, len(raw))
        except FileNotFoundError:
            report = None
        return 0 if send_pending(config, args.state, report) else 1
    except ValueError as error:
        code = str(error)
        print(code if code in ("report_budget", "mime_budget", "queue_budget", "file_size")
              else "fleet_transport_failed", file=sys.stderr)
        return 1
    except (OSError, TypeError, RecursionError, subprocess.SubprocessError):
        print("fleet_transport_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
