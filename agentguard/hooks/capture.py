"""Harmless Phase A logging hook for Antigravity PreToolUse payload capture.

- Reads JSON payload from stdin.
- Recursively masks secrets using AgentGuard's mask_secrets().
- Appends one JSONL record to a log file OUTSIDE the project folder.
- Always exits 0 with {"decision": "allow"} (never blocks during capture).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ensure repo root is importable when invoked directly via `python .../capture.py`
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agentguard.rules.secrets import mask_secrets


def _default_capture_log() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "agentguard" / "captured_hook_payloads.jsonl"
    xdg = os.environ.get("XDG_STATE_HOME")
    base_dir = Path(xdg) if xdg else Path.home() / ".local" / "state"
    return base_dir / "agentguard" / "captured_hook_payloads.jsonl"


def sanitize(obj: Any) -> Any:
    """Recursively mask secrets in strings inside a JSON-compatible structure."""
    if isinstance(obj, str):
        return mask_secrets(obj)
    if isinstance(obj, list):
        return [sanitize(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): sanitize(v) for k, v in obj.items()}
    return obj


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--log", default=None)
    args, _ = parser.parse_known_args(argv)

    log_path = Path(args.log) if args.log else _default_capture_log()
    try:
        raw_stdin = sys.stdin.read()
        try:
            payload: Any = json.loads(raw_stdin) if raw_stdin.strip() else {}
        except Exception:
            payload = {"_raw_unparseable": raw_stdin[:2000]}

        record = {
            "capturedAt": datetime.now(timezone.utc).isoformat(),
            "payload": sanitize(payload),
        }
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:
        # Harmless logging hook never interrupts execution.
        pass

    sys.stdout.write(json.dumps({"decision": "allow"}) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
