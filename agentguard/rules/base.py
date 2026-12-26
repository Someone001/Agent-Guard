"""Base types and context for AgentGuard rules."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from agentguard.models import Action, RuleMatch, Verdict
from agentguard.parser import CommandSegment, Pipeline


@dataclass(frozen=True)
class RuleContext:
    """Context passed to each rule evaluator."""

    project_root: Path
    action: Action
    segment: Optional[CommandSegment] = None
    pipeline: Optional[Pipeline] = None
    cwd: Optional[Path] = None

    @property
    def effective_cwd(self) -> Path:
        return self.cwd if self.cwd is not None else self.project_root


@dataclass(frozen=True)
class Rule:
    """Metadata and evaluator for a single AgentGuard rule."""

    rule_id: str
    title: str
    default_verdict: Verdict
    evaluate_action: Callable[[RuleContext], list[RuleMatch]]
    unoverridable: bool = False
