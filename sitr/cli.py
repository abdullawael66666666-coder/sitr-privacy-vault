"""Command-line interface: sitr analyze|sanitize|restore|serve|sessions"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .engine import MODES, analyze, restore, sanitize
from .files import FileError_, read_text, sanitize_docx
from .server import DEFAULT_VAULT, serve
from .vault import Vault, VaultError


def _passphrase(args) -> str:
    return getattr(args, "passphrase", "") or os.environ.get("SITR_PASSPHRASE", "")


def _input_text(args) -> str:
    if args.file:
        return read_text(args.file)
    return sys.stdin.read()


def _output(args, text: str):
    if getattr(args, "out", None):
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"Wrote {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="sitr", description=__doc__)
    parser.add_argument("--version", action="version", version=f"sitr {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("file", nargs="?", help="Input file (default: stdin)")
        p.add_argument("--custom", action="append", default=[], help="Custom term to protect (repeatable)")
        p.add_argument("--allow", action="append", default=[], help="Allowlisted value to never flag (repeatable)")
        p.add_argument("--min-confidence", type=float, default=0.5)

    p = sub.add_parser("analyze", help="List findings without changing text")
    common(p)

    p = sub.add_parser("sanitize", help="Sanitize text or a file")
    common(p)
    p.add_argument("--mode", choices=MODES, default="pseudonymize")
    p.add_argument("--out", help="Output file (default: stdout)")
    p.add_argument("--vault", default=str(DEFAULT_VAULT))
    p.add_argument("--passphrase", default="", help="Vault passphrase (or SITR_PASSPHRASE env)")
    p.add_argument("--session-name", default="")
    p.add_argument("--report", help="Write a JSON findings report (no original values)")

    p = sub.add_parser("restore", help="Restore pseudonymized text from the vault")
    p.add_argument("file", nargs="?")
    p.add_argument("--session", required=True)
    p.add_argument("--vault", default=str(DEFAULT_VAULT))
    p.add_argument("--passphrase", default="")
    p.add_argument("--out")

    p = sub.add_parser("sessions", help="List vault sessions")
    p.add_argument("--vault", default=str(DEFAULT_VAULT))
    p.add_argument("--passphrase", default="")

    p = sub.add_parser("serve", help="Run the local web UI (loopback only)")
    p.add_argument("--port", type=int, default=8767)
    p.add_argument("--vault", default=str(DEFAULT_VAULT))

    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            serve(port=args.port, vault_path=Path(args.vault))
            return 0
        if args.command == "analyze":
            result = analyze(_input_text(args), args.custom, args.allow, args.min_confidence)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "sessions":
            with Vault(args.vault, _passphrase(args)) as vault:
                print(json.dumps(vault.list_sessions(), ensure_ascii=False, indent=2))
            return 0
        if args.command == "restore":
            with Vault(args.vault, _passphrase(args)) as vault:
                mappings = vault.mappings(args.session)
            _output(args, restore(_input_text(args), mappings))
            return 0
        if args.command == "sanitize":
            return _sanitize(args)
    except (VaultError, FileError_, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


def _sanitize(args) -> int:
    passphrase = _passphrase(args)
    mappings_all: dict[str, str] = {}

    def transform(text: str) -> str:
        result = sanitize(text, args.mode, None, args.custom, args.allow, args.min_confidence)
        mappings_all.update(result["mappings"])
        if args.report:
            Path(args.report).write_text(json.dumps(
                {"counts": result["counts"], "findings": result["findings"], "mode": args.mode},
                ensure_ascii=False, indent=2), encoding="utf-8")
        return result["sanitized"]

    if args.file and Path(args.file).suffix.lower() == ".docx":
        data = sanitize_docx(Path(args.file).read_bytes(), transform)
        out = args.out or (str(Path(args.file).with_suffix("")) + ".sanitized.docx")
        Path(out).write_bytes(data)
        print(f"Wrote {out}", file=sys.stderr)
    else:
        _output(args, transform(_input_text(args)))

    if mappings_all:
        if not passphrase:
            print("Warning: pseudonym mappings were NOT saved (no passphrase). "
                  "Restore will be impossible. Set SITR_PASSPHRASE to use the vault.",
                  file=sys.stderr)
        else:
            with Vault(args.vault, passphrase) as vault:
                session_id = vault.create_session(args.session_name)
                for token, original in mappings_all.items():
                    vault.put(session_id, token, token.strip("[]").rsplit("_", 1)[0], original)
            print(f"Vault session: {session_id} ({len(mappings_all)} mappings)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
