"""YAML configuration loader for AgentGuard.

Security invariants:
- Default config lives OUTSIDE the project folder.
- Any config path located INSIDE project_root is ignored so the agent cannot
  loosen rules or enable audit mode via project files.
- Missing or broken/invalid YAML never loosens any rule.
- AG-010 is always BLOCK and cannot be overridden by config or allowlist.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

from agentguard.models import Verdict
from agentguard.paths import is_within_project
from agentguard.rules import RULES_BY_ID


def default_config_path() -> Path:
    """Return the default user config path outside any project folder."""
    if os.name == "nt":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "agentguard" / "config.yaml"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base_dir = Path(xdg) if xdg else Path.home() / ".config"
    return base_dir / "agentguard" / "config.yaml"


def default_log_path() -> Path:
    """Return the default JSONL decision log path outside any project folder."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "agentguard" / "decisions.jsonl"
    xdg = os.environ.get("XDG_STATE_HOME")
    base_dir = Path(xdg) if xdg else Path.home() / ".local" / "state"
    return base_dir / "agentguard" / "decisions.jsonl"


@dataclass(frozen=True)
class ProjectAllowlist:
    """Per-project allowlist applied strictly per command segment."""

    commands: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()


@dataclass(frozen=True)
class GuardConfig:
    """Loaded AgentGuard configuration."""

    rule_verdicts: dict[str, Verdict] = field(default_factory=dict)
    allowlists: dict[str, ProjectAllowlist] = field(default_factory=dict)
    audit_mode: bool = False
    log_path: Optional[Path] = None
    warnings: tuple[str, ...] = ()

    def effective_verdict_for(self, rule_id: str, default_verdict: Verdict) -> Verdict:
        """Return configured verdict for rule_id, enforcing AG-010 == BLOCK."""
        rule = RULES_BY_ID.get(rule_id)
        if rule is not None and rule.unoverridable:
            return Verdict.BLOCK
        if rule_id == "AG-010":
            return Verdict.BLOCK
        return self.rule_verdicts.get(rule_id, default_verdict)

    def get_allowlist(self, project_root: str | Path) -> ProjectAllowlist:
        """Return allowlist matching project_root (normalized path comparison)."""
        target = _norm_key(project_root)
        for key, allow in self.allowlists.items():
            if _norm_key(key) == target:
                return allow
        return ProjectAllowlist()


def _norm_key(path: str | Path) -> str:
    try:
        resolved = Path(path).resolve(strict=False)
    except Exception:
        resolved = Path(path)
    return str(resolved).replace("\\", "/").rstrip("/").lower()


def _parse_verdict(value: object) -> Optional[Verdict]:
    if not isinstance(value, str):
        return None
    mapping = {"ALLOW": Verdict.ALLOW, "ASK": Verdict.ASK, "BLOCK": Verdict.BLOCK}
    return mapping.get(value.strip().upper())


def load_config(
    path: Optional[str | Path] = None,
    *,
    project_root: Optional[str | Path] = None,
) -> GuardConfig:
    """Load YAML config safely.

    If missing, broken, invalid, or located inside project_root, returns
    strict defaults (never loosening any rule or enabling audit mode).
    """
    cfg_path = Path(path) if path is not None else default_config_path()

    # Security invariant: nothing inside the project folder can change verdicts or enable audit mode.
    if project_root is not None:
        try:
            if is_within_project(str(cfg_path), project_root):
                return GuardConfig(
                    warnings=(
                        f"Ignored config inside project folder ({cfg_path}); using strict defaults.",
                    )
                )
        except Exception:
            return GuardConfig(
                warnings=("Could not verify config location safely; using strict defaults.",)
            )

    if not cfg_path.exists():
        return GuardConfig()

    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except Exception as exc:
        return GuardConfig(
            warnings=(f"Failed to parse config {cfg_path}: {exc}; using strict defaults.",)
        )

    if not isinstance(data, dict):
        return GuardConfig(
            warnings=(f"Config {cfg_path} must be a YAML mapping; using strict defaults.",)
        )

    warnings: list[str] = []
    rule_verdicts: dict[str, Verdict] = {}

    raw_rules = data.get("rules")
    if isinstance(raw_rules, dict):
        for rid, val in raw_rules.items():
            rid_str = str(rid).strip().upper()
            if rid_str == "AG-010":
                warnings.append("Ignored override for AG-010 (always BLOCK).")
                continue
            parsed = _parse_verdict(val)
            if parsed is None:
                warnings.append(f"Ignored invalid verdict {val!r} for rule {rid_str}.")
                continue
            rule_verdicts[rid_str] = parsed
    elif raw_rules is not None:
        warnings.append("Ignored non-mapping 'rules' section in config.")

    allowlists: dict[str, ProjectAllowlist] = {}
    raw_projects = data.get("projects")
    if isinstance(raw_projects, dict):
        for proj_path, proj_cfg in raw_projects.items():
            if not isinstance(proj_cfg, dict):
                continue
            al = proj_cfg.get("allowlist")
            if not isinstance(al, dict):
                continue
            cmds = tuple(str(x).strip() for x in (al.get("commands") or ()) if isinstance(x, str) and x.strip())
            paths = tuple(str(x).strip() for x in (al.get("paths") or ()) if isinstance(x, str) and x.strip())
            rules = tuple(
                str(x).strip().upper()
                for x in (al.get("rules") or ())
                if isinstance(x, str) and str(x).strip().upper() != "AG-010"
            )
            allowlists[str(proj_path)] = ProjectAllowlist(commands=cmds, paths=paths, rules=rules)

    audit_mode = bool(data.get("audit", False)) is True and data.get("audit") is True
    raw_log = data.get("log_path")
    log_path = Path(raw_log) if isinstance(raw_log, str) and raw_log.strip() else None

    return GuardConfig(
        rule_verdicts=rule_verdicts,
        allowlists=allowlists,
        audit_mode=audit_mode,
        log_path=log_path,
        warnings=tuple(warnings),
    )
