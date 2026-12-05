"""Verify and ingest binary OpenPGP attachments using Bix's own key."""
import base64
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from .contracts import SafeParser, decode, fields, now, protected_file, timestamp
from .fleet_contract import validate_report
from .fleet_receiver import config_for, database, store
from .fleet_transport import CIPHER_OVERHEAD, fingerprint, private_config
from .inventory_contract import MAX_INVENTORY_REPORT
from .mail import state_directory

OPENPGP = Path(__file__).resolve().parent.parent / "bix" / "openpgp.mjs"
MAX_CERT = 16 * 1024


def crypto(action, keys, *parameters, payload=b"", output_limit=MAX_CERT):
    result = subprocess.run(
        ["node", str(OPENPGP), action, str(keys), *parameters], input=payload, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=30, check=True,
        env={"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C.UTF-8"},
    )
    if not result.stdout or len(result.stdout) > output_limit:
        raise ValueError("crypto_output")
    return result.stdout


def main():
    parser = SafeParser(prog="mocu-bix-receiver")
    parser.add_argument("--keys", type=Path, required=True)
    actions = parser.add_subparsers(dest="action", required=True, parser_class=SafeParser)
    actions.add_parser("setup")
    ingest = actions.add_parser("ingest")
    ingest.add_argument("--config", type=Path, required=True)
    ingest.add_argument("--state", type=Path, required=True)
    ingest.add_argument("--host", required=True)
    ingest.add_argument("--signer-cert", type=Path, required=True)
    args = parser.parse_args()
    try:
        keys = args.keys.absolute()
        state_directory(keys)
        if args.action == "setup":
            result = decode(crypto("setup", keys))
            fields(result, ("public_key", "fingerprint"))
            public = result["public_key"]
            if not isinstance(public, str) or not public.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----") or (
                not fingerprint(result["fingerprint"])
            ):
                raise ValueError("public_cert")
            sys.stdout.write(public)
            print(result["fingerprint"], file=sys.stderr)
        else:
            config = config_for(private_config(args.config))
            if args.host not in config["hosts"]:
                raise ValueError("host_selector")
            signer = args.signer_cert.absolute()
            uid = signer.lstat().st_uid
            if uid not in (0, os.geteuid()):
                raise ValueError("signer_cert_owner")
            cert = protected_file(signer, uid, MAX_CERT)
            limit = MAX_INVENTORY_REPORT + CIPHER_OVERHEAD
            encrypted = sys.stdin.buffer.read(limit + 1)
            if not 0 < len(encrypted) <= limit:
                raise ValueError("attachment_budget")
            plaintext = crypto(
                "decrypt", keys, base64.b64encode(cert).decode("ascii"),
                config["hosts"][args.host]["signer"], str(MAX_INVENTORY_REPORT),
                payload=encrypted, output_limit=MAX_INVENTORY_REPORT,
            )
            report = decode(plaintext)
            validate_report(report, len(plaintext))
            from .report_delivery import MAX_OPERATIONS_REPORT, kind
            if kind(report) == "operations" and len(encrypted) > MAX_OPERATIONS_REPORT + CIPHER_OVERHEAD:
                raise ValueError("attachment_budget")
            if report["schema_version"] != 3 or report["host_id"] != args.host:
                raise ValueError("attachment_identity")
            with database(args.state) as db:
                inserted = store(db, report, config, timestamp(now()))
            print("report_received" if inserted else "report_duplicate")
        return 0
    except (OSError, ValueError, RecursionError, sqlite3.Error, subprocess.SubprocessError):
        print("bix_receiver_operation_failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
