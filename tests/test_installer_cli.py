"""Tests for agentguard install / uninstall / doctor on Windows paths with spaces."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentguard import ShellCommand, Verdict, check
from agentguard.cli import main as cli_main
from agentguard.installer import HOOK_KEY, install_hook, project_hooks_path, run_doctor, uninstall_hook


class TestInstallerWithSpaces:
    def test_install_doctor_uninstall_with_spaces_in_path(self, tmp_path: Path):
        proj = tmp_path / "my space project"
        proj.mkdir()

        ok, msg = install_hook(proj)
        assert ok, msg
        hooks_file = project_hooks_path(proj)
        assert hooks_file.exists()

        data = json.loads(hooks_file.read_text(encoding="utf-8"))
        assert HOOK_KEY in data
        cmd = data[HOOK_KEY]["PreToolUse"][0]["hooks"][0]["command"]
        assert "--audit" not in cmd  # New installs start in enforce mode

        # Idempotent re-install succeeds
        ok_again, _ = install_hook(proj)
        assert ok_again

        # Doctor passes (including live cmd /c smoke test with spaces in path)
        doc_ok, lines = run_doctor(proj)
        assert doc_ok, "\n".join(lines)
        assert any("Mode: enforce" in line for line in lines)
        assert any('{"decision": "allow"}' in line for line in lines)

        # Uninstall cleans up cleanly
        u_ok, _ = uninstall_hook(proj)
        assert u_ok
        assert not hooks_file.exists()

    def test_install_preserves_existing_hooks_and_uninstall_keeps_them(self, tmp_path: Path):
        proj = tmp_path / "other project"
        agents = proj / ".agents"
        agents.mkdir(parents=True)
        hooks_file = agents / "hooks.json"
        other_hook = {
            "my-linter": {
                "PostToolUse": [
                    {"matcher": "write_file", "hooks": [{"type": "command", "command": "echo lint"}]}
                ]
            }
        }
        hooks_file.write_text(json.dumps(other_hook, indent=2), encoding="utf-8")

        ok, _ = install_hook(proj)
        assert ok
        merged = json.loads(hooks_file.read_text(encoding="utf-8"))
        assert "my-linter" in merged
        assert HOOK_KEY in merged

        u_ok, _ = uninstall_hook(proj)
        assert u_ok
        remaining = json.loads(hooks_file.read_text(encoding="utf-8"))
        assert remaining == other_hook

    def test_install_refuses_to_overwrite_invalid_json(self, tmp_path: Path):
        proj = tmp_path / "broken json proj"
        agents = proj / ".agents"
        agents.mkdir(parents=True)
        hooks_file = agents / "hooks.json"
        hooks_file.write_text("{invalid json", encoding="utf-8")

        ok, msg = install_hook(proj)
        assert not ok
        assert "refusing to overwrite" in msg.lower()
        assert hooks_file.read_text(encoding="utf-8") == "{invalid json"

    def test_cli_install_doctor_uninstall(self, tmp_path: Path, capsys):
        proj = tmp_path / "cli space proj"
        proj.mkdir()
        assert cli_main(["install", str(proj)]) == 0
        assert cli_main(["doctor", str(proj)]) == 0
        assert cli_main(["uninstall", str(proj)]) == 0
        assert not project_hooks_path(proj).exists()

    @pytest.mark.parametrize(
        "cmd",
        [
            "agentguard uninstall .",
            'agentguard uninstall "C:\\my projects\\app"',
            "python -m agentguard uninstall .",
            "python3 -m agentguard uninstall myproj",
        ],
    )
    def test_ag_010_blocks_agent_running_uninstall(self, tmp_path: Path, cmd: str):
        proj = tmp_path / "proj"
        proj.mkdir()
        d = check(ShellCommand(cmd, shell="bash"), proj, audit=True)
        assert d.verdict == Verdict.BLOCK
        assert d.rule_id == "AG-010"
