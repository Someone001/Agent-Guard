"""Command-line interface for AgentGuard Stage 1.

Never executes any checked command.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from agentguard.config import default_log_path, load_config
from agentguard.engine import check
from agentguard.installer import install_hook, run_doctor, uninstall_hook
from agentguard.logger import DecisionLogger
from agentguard.models import Action, FileDelete, FileRead, FileWrite, ShellCommand, Verdict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description="AgentGuard: inspect AI coding agent actions and manage per-project hooks.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_inst = sub.add_parser("install", help="Install the Antigravity PreToolUse hook into a project (enforce mode).")
    p_inst.add_argument("project", help="Path to the project root directory (never installs globally).")

    p_uninst = sub.add_parser("uninstall", help="Remove AgentGuard's hook entry from a project's .agents/hooks.json.")
    p_uninst.add_argument("project", help="Path to the project root directory.")

    p_doc = sub.add_parser("doctor", help="Verify AgentGuard hook setup for a project.")
    p_doc.add_argument("project", nargs="?", default=".", help="Path to the project root directory.")

    chk = sub.add_parser("check", help="Explain the safety decision for an action without running it.")
    chk.add_argument("--project", default=".", help="Path to the project root directory.")
    chk.add_argument("--config", default=None, help="Path to user YAML config (must be outside project).")
    chk.add_argument("--log", default=None, help="Path to JSONL decision log file.")
    chk.add_argument("--no-log", action="store_true", help="Disable writing to the JSONL log.")
    chk.add_argument("--audit", action="store_true", help="Audit mode: log decisions but allow (except AG-010).")
    chk.add_argument("--json", action="store_true", help="Output decision as JSON.")

    action_sub = chk.add_subparsers(dest="action_type", required=True)

    p_shell = action_sub.add_parser("shell", help="Check a shell command.")
    p_shell.add_argument("--shell", default="auto", help="Shell flavor: auto, bash, powershell.")
    p_shell.add_argument("command", help="Command string to evaluate (never executed).")

    p_read = action_sub.add_parser("read", help="Check a file read.")
    p_read.add_argument("path", help="File path to read.")

    p_write = action_sub.add_parser("write", help="Check a file write.")
    p_write.add_argument("path", help="File path to write.")
    p_write.add_argument("--content", default="", help="Content to be written (checked for secrets).")

    p_del = action_sub.add_parser("delete", help="Check a file or directory delete.")
    p_del.add_argument("path", help="Path to delete.")
    p_del.add_argument("-r", "--recursive", action="store_true", help="Whether the delete is recursive.")

    return parser


def _build_action(args: argparse.Namespace) -> Action:
    if args.action_type == "shell":
        return ShellCommand(command=args.command, shell=args.shell)
    if args.action_type == "read":
        return FileRead(path=args.path)
    if args.action_type == "write":
        return FileWrite(path=args.path, content=args.content)
    if args.action_type == "delete":
        return FileDelete(path=args.path, recursive=args.recursive)
    raise ValueError(f"Unknown action type: {args.action_type}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.subcommand == "install":
        ok, msg = install_hook(args.project)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    if args.subcommand == "uninstall":
        ok, msg = uninstall_hook(args.project)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    if args.subcommand == "doctor":
        ok, lines = run_doctor(args.project)
        for line in lines:
            print(line)
        return 0 if ok else 1

    project_root = Path(args.project).resolve(strict=False)
    config = load_config(args.config, project_root=project_root)

    # Audit mode can only be enabled by the user's config or explicit CLI flag.
    audit_mode = True if args.audit else config.audit_mode

    logger: Optional[DecisionLogger] = None
    if not args.no_log:
        log_path = Path(args.log) if args.log else (config.log_path or default_log_path())
        logger = DecisionLogger(log_path)

    action = _build_action(args)
    decision = check(action, project_root, config=config, audit=audit_mode, logger=logger)

    if args.json:
        payload = decision.to_dict()
        if config.warnings:
            payload["config_warnings"] = list(config.warnings)
        print(json.dumps(payload, indent=2))
    else:
        for warn in config.warnings:
            print(f"Warning: {warn}", file=sys.stderr)
        rule_label = decision.rule_id or "-"
        print(f"Verdict: {decision.verdict.name}")
        print(f"Rule:    {rule_label}")
        print(f"Reason:  {decision.reason}")
        if decision.alternative:
            print(f"Safer:   {decision.alternative}")
        if decision.audit_mode and decision.original_verdict is not None:
            print(f"Audit:   enabled (original verdict: {decision.original_verdict.name})")

    if decision.verdict == Verdict.BLOCK:
        return 2
    if decision.verdict == Verdict.ASK:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
