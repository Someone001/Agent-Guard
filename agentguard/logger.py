"""Local JSON Lines decision logger with secret masking.

Failure invariant: if logging fails for any reason, the decision verdict MUST
stay the same and no exception is raised.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from agentguard.config import default_log_path
from agentguard.models import Action, Decision, FileDelete, FileRead, FileWrite, ShellCommand
from agentguard.rules.secrets import mask_secrets


def _summarize_action(action: Action) -> dict[str, object]:
    if isinstance(action, ShellCommand):
        return {
            "type": "shell",
            "shell": action.shell,
            "command": mask_secrets(action.command),
        }
    if isinstance(action, FileRead):
        return {"type": "read", "path": mask_secrets(action.path)}
    if isinstance(action, FileWrite):
        return {
            "type": "write",
            "path": mask_secrets(action.path),
            "content_length": len(action.content),
        }
    if isinstance(action, FileDelete):
        return {
            "type": "delete",
            "path": mask_secrets(action.path),
            "recursive": action.recursive,
        }
    return {"type": type(action).__name__}


class DecisionLogger:
    """Append-only JSONL logger that masks secrets before writing."""

    def __init__(self, path: Optional[str | Path] = None) -> None:
        self.path = Path(path) if path is not None else default_log_path()

    def log(self, action: Action, project_root: str | Path, decision: Decision) -> None:
        """Write one JSONL record. Never raises — failures never alter decisions."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "project_root": str(project_root),
                "action": _summarize_action(action),
                "verdict": decision.verdict.name,
                "original_verdict": (
                    decision.original_verdict.name
                    if decision.original_verdict is not None
                    else decision.verdict.name
                ),
                "rule_id": decision.rule_id,
                "reason": mask_secrets(decision.reason),
                "alternative": mask_secrets(decision.alternative) if decision.alternative else None,
                "audit_mode": decision.audit_mode,
            }
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception:
            # Logging failures must NEVER change the decision or crash the guard.
            pass
