"""Command line entry point."""
import argparse
import sys
from pathlib import Path

from .collectors import collect
from .contracts import MAX_REPORT, decode, encode, load_config
from .mail import event, render, send_run

CONFIG = "/etc/mocu-sysdata-collector/config.json"
STATE = "/var/lib/mocu-sysdata-collector"


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message):
        self.exit(2, "invalid_arguments\n")


def main():
    parser = Parser(prog="mocu-sysdata-collector")
    parser.add_argument("--config", type=Path, default=Path(CONFIG))
    commands = parser.add_subparsers(dest="command", required=True, parser_class=Parser)
    commands.add_parser("collect", help="Write a JSON report to stdout")
    mime = commands.add_parser("render-mail", help="Write a MIME message to stdout")
    mime.add_argument("report", type=Path, help="Local report file or - for stdin")
    run = commands.add_parser("run", help="Collect and explicitly hand off mail")
    run.add_argument("--send", action="store_true", required=True)
    run.add_argument("--state-dir", type=Path)

    args = parser.parse_args()
    try:
        config = load_config(args.config.absolute())
    except (OSError, ValueError, RecursionError):
        event("invalid_config")
        return 2
    try:
        if args.command == "collect":
            sys.stdout.buffer.write(encode(collect(config)) + b"\n")
        elif args.command == "render-mail":
            if args.report == Path("-"):
                raw = sys.stdin.buffer.read(MAX_REPORT + 2)
            else:
                with args.report.open("rb") as stream:
                    raw = stream.read(MAX_REPORT + 2)
            if len(raw.removesuffix(b"\n")) > MAX_REPORT:
                raise ValueError("report_size")
            sys.stdout.buffer.write(render(decode(raw), config))
        else:
            if config["environment"] == "sandbox" and args.state_dir is None:
                event("sandbox_state_required")
                return 2
            directory = (args.state_dir or Path(STATE)).absolute()
            return 0 if send_run(config, directory, collect) else 1
    except (OSError, ValueError, RecursionError):
        event("operation_failed")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
