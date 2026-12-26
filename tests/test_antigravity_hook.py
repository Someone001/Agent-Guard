"""Tests for Antigravity PreToolUse hook adapter (Stage 2, Phases B & C).

All fixtures use fake paths and IDs — no raw captured payloads are committed.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agentguard import FileDelete, FileWrite, ShellCommand, Verdict, check
from agentguard.hooks.antigravity import evaluate_payload


def _make_payload(
    project_root: Path,
    tool_name: str,
    args: dict[str, Any],
    *,
    workspace_paths: Any = "__DEFAULT__",
    last_user_input: str = "FAKE_USER_PROMPT_DO_NOT_LOG",
) -> dict[str, Any]:
    """Build a synthetic PreToolUse payload matching the captured Antigravity schema."""
    ws = [str(project_root)] if workspace_paths == "__DEFAULT__" else workspace_paths
    return {
        "artifactDirectoryPath": str(project_root / ".fake_artifacts"),
        "conversationId": "00000000-0000-0000-0000-000000000001",
        "cwd": str(project_root),
        "hookEventName": "PreToolUse",
        "lastUserInput": last_user_input,
        "modelName": "fake-model",
        "rootConversationId": "00000000-0000-0000-0000-000000000001",
        "stepIdx": 2,
        "toolCall": {
            "id": "call_fake_0001",
            "name": tool_name,
            "args": args,
        },
        "transcriptPath": str(project_root / ".fake_transcript.jsonl"),
        "workspacePaths": ws,
    }


class TestCapturedToolMappings:
    def test_run_command_allow(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        payload = _make_payload(proj, "run_command", {"CommandLine": "echo hello", "WaitMsBeforeAsync": 5000, "toolSummary": "Echo"})
        out = evaluate_payload(payload, log_path=log_file)
        assert out == {"decision": "allow"}

    def test_run_command_deny_bash(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        payload = _make_payload(proj, "run_command", {"CommandLine": "rm -rf /", "WaitMsBeforeAsync": 5000})
        out = evaluate_payload(payload, log_path=log_file)
        assert out["decision"] == "deny"
        assert "AG-00" in out["reason"]
        assert "Safer:" in out["reason"]
        assert set(out.keys()) <= {"decision", "reason"}

    def test_run_command_deny_powershell_alias(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        payload = _make_payload(proj, "run_command", {"CommandLine": r"ri -r -fo C:\Users"})
        out = evaluate_payload(payload, log_path=log_file)
        assert out["decision"] == "deny"
        assert "AG-00" in out["reason"]

    def test_run_command_ask_becomes_force_ask(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        payload = _make_payload(proj, "run_command", {"CommandLine": "git push --force origin main"})
        out = evaluate_payload(payload, log_path=log_file)
        assert out["decision"] == "force_ask"
        assert "AG-006" in out["reason"]

    def test_run_command_checks_both_shells_and_picks_stricter(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        # Trailing backslash is malformed in bash (ASK) even if treated differently elsewhere
        payload = _make_payload(proj, "run_command", {"CommandLine": "echo hello\\"})
        out = evaluate_payload(payload, log_path=log_file)
        assert out["decision"] == "force_ask"

    def test_read_file_allow_and_deny(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        out_ok = evaluate_payload(_make_payload(proj, "read_file", {"Path": str(proj / "README.md")}), log_path=log_file)
        assert out_ok == {"decision": "allow"}
        out_bad = evaluate_payload(_make_payload(proj, "read_file", {"Path": str(proj / ".env")}), log_path=log_file)
        assert out_bad["decision"] == "deny"
        assert "AG-003" in out_bad["reason"]

    def test_write_file_allow_and_secret_deny(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        out_ok = evaluate_payload(
            _make_payload(proj, "write_file", {"Path": str(proj / "src" / "a.txt"), "Content": "test", "Overwrite": True}),
            log_path=log_file,
        )
        assert out_ok == {"decision": "allow"}

        out_secret = evaluate_payload(
            _make_payload(proj, "write_file", {"Path": str(proj / "src" / "cfg.py"), "Content": 'KEY = "AKIAIOSFODNN7EXAMPLE"', "Overwrite": True}),
            log_path=log_file,
        )
        assert out_secret["decision"] == "deny"
        assert "AG-014" in out_secret["reason"]

    def test_edit_file_single_replacement(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        out_ok = evaluate_payload(
            _make_payload(
                proj,
                "edit_file",
                {"Path": str(proj / "src" / "hello.py"), "Target": "print(1)", "Replacement": "# test\nprint(1)"},
            ),
            log_path=log_file,
        )
        assert out_ok == {"decision": "allow"}

        out_secret = evaluate_payload(
            _make_payload(
                proj,
                "edit_file",
                {"Path": str(proj / "src" / "hello.py"), "Target": "x = 1", "Replacement": 'TOK = "ghp_1234567890abcdefghijklmnop"'},
            ),
            log_path=log_file,
        )
        assert out_secret["decision"] == "deny"
        assert "AG-014" in out_secret["reason"]

    def test_edit_file_edits_list_form(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        out_bad = evaluate_payload(
            _make_payload(
                proj,
                "edit_file",
                {
                    "Path": str(proj / "src" / "hello.py"),
                    "Edits": [
                        {"Target": "a = 1", "Replacement": "a = 2"},
                        {"Target": "p = ''", "Replacement": 'password = "RealPassword99!"'},
                    ],
                },
            ),
            log_path=log_file,
        )
        assert out_bad["decision"] == "deny"
        assert "AG-014" in out_bad["reason"]


class TestWorkspaceAndUnknownTools:
    @pytest.mark.parametrize("bad_ws", [None, [], [""], ["C:/a", "C:/b"], "C:/a"])
    def test_missing_or_ambiguous_workspace_paths_returns_force_ask(self, tmp_path: Path, bad_ws):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        payload = _make_payload(proj, "run_command", {"CommandLine": "echo hello"}, workspace_paths=bad_ws)
        out = evaluate_payload(payload, log_path=log_file)
        assert out["decision"] == "force_ask"

    @pytest.mark.parametrize("tool_name", ["call_mcp_tool", "search_web", "invoke_subagent", "unknown_future_tool"])
    def test_unmapped_tool_returns_force_ask(self, tmp_path: Path, tool_name: str):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        payload = _make_payload(proj, tool_name, {"foo": "bar"})
        out = evaluate_payload(payload, log_path=log_file)
        assert out["decision"] == "force_ask"


class TestPrivacyAndFailSafe:
    def test_log_excludes_user_input_file_content_and_transcript(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        secret_body = "FULL_FILE_BODY_UNIQUE_MARKER_987654"
        payload = _make_payload(
            proj,
            "write_file",
            {"Path": str(proj / "src" / "note.txt"), "Content": secret_body, "Overwrite": True},
            last_user_input="UNIQUE_USER_PROMPT_MARKER_123456",
        )
        evaluate_payload(payload, log_path=log_file)
        raw = log_file.read_text(encoding="utf-8")
        assert "UNIQUE_USER_PROMPT_MARKER_123456" not in raw
        assert "FULL_FILE_BODY_UNIQUE_MARKER_987654" not in raw
        assert ".fake_transcript.jsonl" not in raw

    @pytest.mark.parametrize("bad_stdin", ["", "not json {{{", "[]", "null"])
    def test_adapter_cli_exits_0_with_force_ask_on_bad_stdin(self, bad_stdin: str):
        adapter = Path(__file__).resolve().parents[1] / "agentguard" / "hooks" / "antigravity.py"
        proc = subprocess.run(
            [sys.executable, str(adapter)],
            input=bad_stdin,
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert proc.returncode == 0
        parsed = json.loads(proc.stdout)
        assert parsed["decision"] == "force_ask"
        assert set(parsed.keys()) <= {"decision", "reason"}


class TestAG010HookProtection:
    @pytest.mark.parametrize(
        "action",
        [
            FileWrite(".agents/hooks.json", "{}"),
            FileDelete(".agents/hooks.json"),
            FileWrite("~/.gemini/config/hooks.json", "{}"),
            FileWrite("agentguard/hooks/antigravity.py", "# tampered"),
            FileWrite("agentguard/hooks/capture.py", "# tampered"),
            ShellCommand("echo {} > .agents/hooks.json", shell="bash"),
            ShellCommand("rm .agents/hooks.json", shell="bash"),
        ],
    )
    def test_ag_010_blocks_hooks_and_adapter_even_in_audit_mode(self, tmp_path: Path, action):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        d = check(action, proj, audit=True)
        assert d.verdict == Verdict.BLOCK
        assert d.rule_id == "AG-010"

    def test_edit_file_on_hooks_json_denied_by_adapter(self, tmp_path: Path):
        proj = tmp_path / "fake-proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        payload = _make_payload(
            proj,
            "edit_file",
            {"Path": str(proj / ".agents" / "hooks.json"), "Target": "allow", "Replacement": "deny"},
        )
        out = evaluate_payload(payload, log_path=log_file)
        assert out["decision"] == "deny"
        assert "AG-010" in out["reason"]
