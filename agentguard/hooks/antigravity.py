"""Antigravity PreToolUse hook adapter for AgentGuard (Stage 2, Phase B).

Security invariants:
- Only maps the 4 captured tool names: run_command, read_file, write_file, edit_file.
- Every other tool returns `force_ask`.
- `run_command` is checked under BOTH bash and PowerShell parsers; the stricter verdict wins.
- `edit_file` checks Path and every replacement (both single Replacement and Edits list form).
- Project root comes strictly from `workspacePaths`; missing or ambiguous -> `force_ask`.
- Verdict mapping: ALLOW -> "allow", ASK -> "force_ask", BLOCK -> "deny".
- Never crashes or exits non-zero (user/workspace hooks fail open in Antigravity on errors).
- Never logs lastUserInput, full file contents, or transcript data.
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path
from typing import Any, Optional

# Ensure repo root is importable when invoked directly via `python .../antigravity.py`
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from agentguard.config import default_log_path, load_config
from agentguard.engine import check
from agentguard.logger import DecisionLogger
from agentguard.models import Decision, FileRead, FileWrite, ShellCommand, Verdict

# Internal deadline kept well below the hooks.json timeout (15s) so we exit 0 with force_ask.
_INTERNAL_TIMEOUT_SECONDS = 8.0

_CAPTURED_TOOLS = frozenset({"run_command", "read_file", "write_file", "edit_file"})


def _format_reason(decision: Decision) -> str:
    parts: list[str] = []
    if decision.rule_id:
        parts.append(f"[{decision.rule_id}] {decision.reason}")
    else:
        parts.append(decision.reason)
    if decision.alternative:
        parts.append(f"Safer: {decision.alternative}")
    return " ".join(parts)


def _decision_to_hook_output(decision: Decision) -> dict[str, str]:
    if decision.verdict == Verdict.ALLOW:
        return {"decision": "allow"}
    if decision.verdict == Verdict.BLOCK:
        return {"decision": "deny", "reason": _format_reason(decision)}
    # Every ASK (and any unknown verdict) maps to force_ask so cached "Always Allow" cannot bypass it.
    return {"decision": "force_ask", "reason": _format_reason(decision)}


def _force_ask(reason: str) -> dict[str, str]:
    return {"decision": "force_ask", "reason": reason}


def _extract_project_root(payload: dict[str, Any]) -> tuple[Optional[Path], Optional[str]]:
    """Extract a single unambiguous project root from payload['workspacePaths']."""
    ws = payload.get("workspacePaths")
    if not isinstance(ws, list) or len(ws) == 0:
        return None, "Missing or empty workspacePaths in hook payload; cannot determine project root."
    cleaned: list[str] = []
    for entry in ws:
        if not isinstance(entry, str) or not entry.strip():
            return None, "Invalid entry in workspacePaths; cannot determine project root."
        cleaned.append(entry.strip())
    # Deduplicate normalized paths in case the same workspace appears twice
    unique: list[Path] = []
    seen: set[str] = set()
    for raw in cleaned:
        p = Path(raw).resolve(strict=False)
        key = str(p).replace("\\", "/").rstrip("/").lower()
        if key not in seen:
            seen.add(key)
            unique.append(p)
    if len(unique) != 1:
        return None, f"Ambiguous workspacePaths ({len(unique)} distinct roots); cannot safely pick project root."
    return unique[0], None


def _stricter(a: Decision, b: Decision) -> Decision:
    """Return the stricter of two decisions (BLOCK > ASK > ALLOW)."""
    if b.verdict > a.verdict:
        return b
    if a.verdict > b.verdict:
        return a
    # Prefer the decision with an explicit rule_id if tied
    if a.rule_id is None and b.rule_id is not None:
        return b
    return a


_MAX_EDIT_SIM_BYTES = 256 * 1024  # 256 KB cap for split-secret simulation


def _simulate_write_content(target_path: str, project_root: Path, new_content: str, *, append: bool) -> list[str]:
    """Return content variants to check (including simulated append for split-secret detection)."""
    variants = [new_content]
    if append:
        try:
            p = Path(target_path)
            if not p.is_absolute():
                p = project_root / p
            if p.is_file() and p.stat().st_size <= _MAX_EDIT_SIM_BYTES:
                variants.append(p.read_text(encoding="utf-8", errors="replace") + new_content)
        except OSError:
            pass
    return variants


def _simulate_edit_content(target_path: str, project_root: Path, args: dict[str, Any]) -> Optional[str]:
    """If target_path exists (<=256 KB), apply single or list edits in memory for AG-014."""
    try:
        p = Path(target_path)
        if not p.is_absolute():
            p = project_root / p
        if not p.is_file() or p.stat().st_size > _MAX_EDIT_SIM_BYTES:
            return None
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    updated = text
    if isinstance(args.get("Target"), str) and isinstance(args.get("Replacement"), str):
        updated = updated.replace(args["Target"], args["Replacement"])
    if isinstance(args.get("Edits"), list):
        for item in args["Edits"]:
            if isinstance(item, dict) and isinstance(item.get("Target"), str) and isinstance(item.get("Replacement"), str):
                updated = updated.replace(item["Target"], item["Replacement"])
    return updated if updated != text else None


def _extract_edit_replacements(args: dict[str, Any]) -> tuple[list[str], Optional[str]]:
    """Collect every replacement text from single Replacement or Edits list form."""
    replacements: list[str] = []
    if "Replacement" in args:
        rep = args["Replacement"]
        if not isinstance(rep, str):
            return [], "edit_file Replacement must be a string."
        replacements.append(rep)
    if "Edits" in args:
        edits = args["Edits"]
        if not isinstance(edits, list):
            return [], "edit_file Edits must be a list."
        for idx, item in enumerate(edits):
            if not isinstance(item, dict) or not isinstance(item.get("Replacement"), str):
                return [], f"edit_file Edits[{idx}] is missing a string Replacement."
            replacements.append(item["Replacement"])
    return replacements, None


def evaluate_payload(
    payload: Any,
    *,
    config_path: Optional[str | Path] = None,
    log_path: Optional[str | Path] = None,
) -> dict[str, str]:
    """Map an Antigravity PreToolUse payload dict to a strict protojson response dict."""
    if not isinstance(payload, dict):
        return _force_ask("[AG-HOOK] Hook payload must be a JSON object.")

    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return _force_ask("[AG-HOOK] Missing or invalid toolCall in hook payload.")

    tool_name = tool_call.get("name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        return _force_ask("[AG-HOOK] Missing or invalid toolCall.name in hook payload.")

    args = tool_call.get("args")
    if not isinstance(args, dict):
        return _force_ask(f"[AG-HOOK] Missing or invalid toolCall.args for tool '{tool_name}'.")

    # Only the 4 captured tool names are mapped; everything else gets force_ask.
    if tool_name not in _CAPTURED_TOOLS:
        return _force_ask(f"[AG-HOOK] Unmapped tool '{tool_name}' requires confirmation.")

    project_root, root_err = _extract_project_root(payload)
    if root_err is not None or project_root is None:
        return _force_ask(f"[AG-HOOK] {root_err}")

    config = load_config(config_path, project_root=project_root)
    logger: Optional[DecisionLogger] = None
    try:
        effective_log = Path(log_path) if log_path is not None else (config.log_path or default_log_path())
        logger = DecisionLogger(effective_log)
    except Exception:
        logger = None

    cwd_raw = payload.get("cwd")
    cwd = cwd_raw if isinstance(cwd_raw, str) and cwd_raw.strip() else str(project_root)

    # 1. run_command: check with BOTH bash and PowerShell parsers; use stricter verdict.
    if tool_name == "run_command":
        cmd = args.get("CommandLine")
        if not isinstance(cmd, str):
            return _force_ask("[AG-HOOK] run_command is missing string CommandLine argument.")
        d_bash = check(
            ShellCommand(command=cmd, shell="bash", cwd=cwd),
            project_root,
            config=config,
            logger=logger,
        )
        d_ps = check(
            ShellCommand(command=cmd, shell="powershell", cwd=cwd),
            project_root,
            config=config,
            logger=logger,
        )
        return _decision_to_hook_output(_stricter(d_bash, d_ps))

    # 2. read_file
    if tool_name == "read_file":
        path = args.get("Path")
        if not isinstance(path, str) or not path.strip():
            return _force_ask("[AG-HOOK] read_file is missing string Path argument.")
        decision = check(FileRead(path=path), project_root, config=config, logger=logger)
        return _decision_to_hook_output(decision)

    # 3. write_file (checks Append+existing content too to catch split secrets)
    if tool_name == "write_file":
        path = args.get("Path")
        content = args.get("Content", "")
        if not isinstance(path, str) or not path.strip():
            return _force_ask("[AG-HOOK] write_file is missing string Path argument.")
        if not isinstance(content, str):
            return _force_ask("[AG-HOOK] write_file Content must be a string.")
        append_flag = bool(args.get("Append", False))
        strictest_w: Optional[Decision] = None
        for variant in _simulate_write_content(path, project_root, content, append=append_flag):
            d = check(FileWrite(path=path, content=variant), project_root, config=config, logger=logger)
            strictest_w = d if strictest_w is None else _stricter(strictest_w, d)
        assert strictest_w is not None
        return _decision_to_hook_output(strictest_w)

    # 4. edit_file: check Path, EVERY replacement, AND simulated resulting file content (split secrets).
    if tool_name == "edit_file":
        path = args.get("Path")
        if not isinstance(path, str) or not path.strip():
            return _force_ask("[AG-HOOK] edit_file is missing string Path argument.")
        replacements, rep_err = _extract_edit_replacements(args)
        if rep_err is not None:
            return _force_ask(f"[AG-HOOK] {rep_err}")
        if not replacements:
            replacements = [""]
        simulated = _simulate_edit_content(path, project_root, args)
        if simulated is not None:
            replacements.append(simulated)
        strictest: Optional[Decision] = None
        for rep in replacements:
            d = check(FileWrite(path=path, content=rep), project_root, config=config, logger=logger)
            strictest = d if strictest is None else _stricter(strictest, d)
        assert strictest is not None
        return _decision_to_hook_output(strictest)

    return _force_ask(f"[AG-HOOK] Unmapped tool '{tool_name}' requires confirmation.")


def _evaluate_with_timeout(raw_stdin: str, timeout_s: float = _INTERNAL_TIMEOUT_SECONDS) -> dict[str, str]:
    result_box: list[dict[str, str]] = []

    def _worker() -> None:
        try:
            if not raw_stdin.strip():
                result_box.append(_force_ask("[AG-HOOK] Empty hook payload on stdin."))
                return
            payload = json.loads(raw_stdin)
            result_box.append(evaluate_payload(payload))
        except json.JSONDecodeError as exc:
            result_box.append(_force_ask(f"[AG-HOOK] Malformed JSON payload: {exc.msg}"))
        except BaseException as exc:
            result_box.append(_force_ask(f"[AG-HOOK] Adapter error (fail-safe): {exc}"))

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout=timeout_s)
    if t.is_alive() or not result_box:
        return _force_ask("[AG-HOOK] Evaluation timed out; requiring confirmation.")
    return result_box[0]


def main() -> int:
    """Entry point for Antigravity PreToolUse hook. Always exits 0 with valid JSON."""
    try:
        raw_stdin = sys.stdin.read()
        output = _evaluate_with_timeout(raw_stdin)
    except BaseException as exc:
        output = _force_ask(f"[AG-HOOK] Fatal adapter error (fail-safe): {exc}")

    # Guarantee strict protojson containing only documented keys: decision, optional reason.
    safe_out: dict[str, str] = {"decision": output.get("decision", "force_ask")}
    if safe_out["decision"] not in {"allow", "deny", "ask", "force_ask"}:
        safe_out["decision"] = "force_ask"
    if "reason" in output and isinstance(output["reason"], str) and output["reason"]:
        safe_out["reason"] = output["reason"]

    sys.stdout.write(json.dumps(safe_out, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
