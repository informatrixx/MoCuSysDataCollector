"""MIME rendering and bounded local handoff."""
import fcntl
import hashlib
import os
import signal
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import format_datetime
from pathlib import Path

from .contracts import MAX_REPORT, decode, encode, fields, matches, timestamp, validate

MAX_PENDING = 3
MAX_ATTEMPTS = 3
MAX_AGE = timedelta(hours=72)
UUID_PATTERN = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
SENDMAIL = "/usr/sbin/sendmail"
SUBJECT = "[MoCuSysDataCollector] "


def event(code):
    print(code, file=sys.stderr)


def report_bytes(report, config):
    validate(report)
    if report["host_id"] != config["host_id"] or report["environment"] != config["environment"]:
        raise ValueError("report_identity")
    encoded = encode(report)
    if len(encoded) > MAX_REPORT:
        raise ValueError("report_size")
    return encoded


def render(report, config):
    encoded = report_bytes(report, config)
    message = EmailMessage(policy=SMTP)
    message["From"] = config["sender"]
    message["To"] = config["recipient"]
    message["Subject"] = SUBJECT + report["host_id"]
    message["Date"] = format_datetime(timestamp(report["collected_at"]))
    domain = config["sender"].rsplit("@", 1)[1]
    message["Message-ID"] = f"<{report['report_id']}@{domain}>"
    message.set_content(f"Host: {report['host_id']}\nErfasst: {report['collected_at']}\n", charset="utf-8")
    message.add_attachment(encoded, maintype="application", subtype="json", filename="linux-status-v1.json")
    message.get_payload()[1].set_param("charset", "utf-8")
    return message.as_bytes()


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write(path, data, *, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".mocu-tmp-", delete=False) as handle:
        temporary = Path(handle.name)
        try:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            os.replace(temporary, path)
            sync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def state_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    metadata = path.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
        raise ValueError("state_directory")


def handoff(message, report, config, directory):
    if config["environment"] == "sandbox":
        inbox = directory / "test-inbox"
        state_directory(inbox)
        atomic_write(inbox / f"{report['report_id']}.eml", message)
        return True
    with subprocess.Popen(
        [SENDMAIL, "-i", "-f", config["sender"], "--", config["recipient"]],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, start_new_session=True,
    ) as process:
        try:
            process.communicate(message, timeout=20)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            return False
        return process.returncode == 0


def load_pending(directory, config, route, instant):
    pending = []
    for path in directory.glob("report-*.json"):
        report_id = path.name.removeprefix("report-").removesuffix(".json")
        if not matches(report_id, UUID_PATTERN):
            continue
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise ValueError("pending_file")
                raw = stream.read(MAX_REPORT + 1025)
            if len(raw) > MAX_REPORT + 1024:
                raise ValueError("size")
            entry = decode(raw)
            fields(entry, ("attempts", "route", "report"))
            report = entry["report"]
            report_bytes(report, config)
            if entry["route"] != route or report["report_id"] != report_id:
                raise ValueError("pending_identity")
            if type(entry["attempts"]) is not int or not 0 <= entry["attempts"] < MAX_ATTEMPTS:
                raise ValueError("attempts")
            collected_at = timestamp(report["collected_at"])
            if instant - collected_at >= MAX_AGE or collected_at > instant + timedelta(minutes=5):
                raise ValueError("pending_time")
        except (OSError, ValueError, RecursionError):
            event("queue_entry_discarded")
            path.unlink(missing_ok=True)
            sync_directory(directory)
            continue
        pending.append((collected_at, path, entry))
    pending.sort(key=lambda item: (item[0], item[1]))
    return pending


def send_run(config, directory, collect_report, submit=handoff):
    state_directory(directory)
    route = hashlib.sha256(encode([config["sender"], config["recipient"]])).hexdigest()
    lock = os.open(directory / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(lock, "rb+") as guard:
        info = os.fstat(guard.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("lock_file")
        try:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            event("run_in_progress")
            return False

        for temporary in directory.glob(".mocu-tmp-*"):
            if not temporary.is_dir():
                temporary.unlink(missing_ok=True)
        instant = datetime.now(timezone.utc)
        pending = load_pending(directory, config, route, instant)
        report = collect_report(config)
        report_bytes(report, config)
        path = directory / f"report-{report['report_id']}.json"
        entry = {"attempts": 0, "route": route, "report": report}
        # Drop the oldest before appending, including when a previous run was interrupted.
        for _, old_path, _ in pending[:-(MAX_PENDING - 1)]:
            old_path.unlink()
            sync_directory(directory)
            event("queue_overflow")
        pending = pending[-(MAX_PENDING - 1):]
        atomic_write(path, encode(entry))
        pending.append((timestamp(report["collected_at"]), path, entry))

        all_accepted = True
        for _, path, entry in pending:
            report = entry["report"]
            message = render(report, config)
            entry["attempts"] += 1
            atomic_write(path, encode(entry))
            try:
                accepted = submit(message, report, config, directory)
            except (OSError, subprocess.SubprocessError, ValueError):
                accepted = False
            if accepted:
                event("handoff_accepted")
            else:
                event("handoff_failed")
                all_accepted = False
            if accepted or entry["attempts"] >= MAX_ATTEMPTS:
                path.unlink()
                sync_directory(directory)
                if not accepted:
                    event("queue_retry_limit")
        return all_accepted
