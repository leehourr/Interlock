"""Interlock CLI — admin subcommands for the plugin.

Subcommands:
  install-skills   Copy .claude/commands/pentest-*.md into ~/.claude/commands/
                   so the slash commands resolve from any directory.
  verify-audit     Re-walk the append-only audit log's hash chain and report
                   whether any line was edited, inserted, or removed.

Not for the MCP server itself — that's `interlock-stdio`.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent
SKILL_SRC = REPO_ROOT / ".claude" / "commands"
SKILL_DST = Path.home() / ".claude" / "commands"


def cmd_install_skills(args: argparse.Namespace) -> int:
    if not SKILL_SRC.is_dir():
        print(f"error: skill source dir not found: {SKILL_SRC}", file=sys.stderr)
        return 1

    skills = sorted(SKILL_SRC.glob("pentest-*.md"))
    if not skills:
        print(f"error: no pentest-*.md skills under {SKILL_SRC}", file=sys.stderr)
        return 1

    SKILL_DST.mkdir(parents=True, exist_ok=True)

    copied, skipped = [], []
    for src in skills:
        dst = SKILL_DST / src.name
        if dst.exists() and not args.force:
            skipped.append(src.name)
            continue
        shutil.copy2(src, dst)
        copied.append(src.name)

    for name in copied:
        print(f"  installed  {name}")
    for name in skipped:
        print(f"  skipped    {name}  (exists; pass --force to overwrite)")
    print(f"\ndst: {SKILL_DST}")
    print(f"copied: {len(copied)}   skipped: {len(skipped)}")
    return 0


def cmd_verify_audit(args: argparse.Namespace) -> int:
    # Imported here so `install-skills` has no reason to pull in the safety
    # module (and its REPORTS_ROOT resolution) on an unrelated command.
    import safety

    path = Path(args.log).resolve() if args.log else safety._audit_path()
    report = safety.verify_audit(path)

    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if report.get("ok") else 2

    if report.get("ok"):
        n = report.get("records", 0)
        note = report.get("note")
        print(f"  OK  audit chain intact — {n} record(s)" + (f"  ({note})" if note else ""))
        print(f"\nlog: {path}")
        return 0

    print(f"  TAMPERED  chain broke at line {report.get('broken_at', '?')}", file=sys.stderr)
    print(f"            reason: {report.get('reason', 'unknown')}", file=sys.stderr)
    print(f"            verified {report.get('records', 0)} record(s) before the break", file=sys.stderr)
    print(f"\nlog: {path}", file=sys.stderr)
    return 2


def main() -> int:
    parser = argparse.ArgumentParser(prog="interlock")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_install = sub.add_parser(
        "install-skills",
        help="copy pentest-* slash commands into ~/.claude/commands/",
    )
    p_install.add_argument(
        "--force", action="store_true", help="overwrite existing skills"
    )
    p_install.set_defaults(func=cmd_install_skills)

    p_audit = sub.add_parser(
        "verify-audit",
        help="check the append-only audit log's hash chain for tampering",
    )
    p_audit.add_argument(
        "--log", default="", help="path to audit.jsonl (default: REPORTS_ROOT/audit.jsonl)"
    )
    p_audit.add_argument(
        "--json", action="store_true", help="emit the verification report as JSON"
    )
    p_audit.set_defaults(func=cmd_verify_audit)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
