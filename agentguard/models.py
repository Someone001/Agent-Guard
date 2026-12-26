"""Core data models for AgentGuard."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional, Union


class Verdict(IntEnum):
    """Decision verdicts ordered by severity."""

    ALLOW = 0
    ASK = 1
    BLOCK = 2

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class ShellCommand:
    """Represents a shell command action."""

    command: str
    shell: str = "auto"  # "auto", "bash", "powershell"
    cwd: Optional[str] = None


@dataclass(frozen=True)
class FileRead:
    """Represents reading a file."""

    path: str


@dataclass(frozen=True)
class FileWrite:
    """Represents writing or modifying a file."""

    path: str
    content: str = ""


@dataclass(frozen=True)
class FileDelete:
    """Represents deleting a file or directory."""

    path: str
    recursive: bool = False


Action = Union[ShellCommand, FileRead, FileWrite, FileDelete]


@dataclass(frozen=True)
class RuleMatch:
    """A single rule hit produced during evaluation."""

    rule_id: str
    verdict: Verdict
    reason: str
    alternative: Optional[str] = None
    segment: Optional[str] = None


@dataclass(frozen=True)
class Decision:
    """Final decision returned by check()."""

    verdict: Verdict
    rule_id: Optional[str]
    reason: str
    alternative: Optional[str] = None
    matches: tuple[RuleMatch, ...] = field(default_factory=tuple)
    audit_mode: bool = False
    original_verdict: Optional[Verdict] = None

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "verdict": self.verdict.name,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "alternative": self.alternative,
            "audit_mode": self.audit_mode,
        }
        if self.original_verdict is not None:
            data["original_verdict"] = self.original_verdict.name
        return data
