"""Tests for Stage 2+ limitation fixes: static script inspection, package.json scripts,
ANSI-C hex decoding, additional encoded pipes, and split-secret detection.

NEVER executes any checked script or command.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentguard import ShellCommand, Verdict, check
from agentguard.hooks.antigravity import evaluate_payload


class TestScriptFileInspection:
    def test_shell_script_with_dangerous_command_blocked(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        script = proj / "cleanup.sh"
        script.write_text("#!/bin/bash\nrm -rf /\n", encoding="utf-8")
        d = check(ShellCommand("./cleanup.sh", shell="bash"), proj)
        assert d.verdict == Verdict.BLOCK
        assert d.rule_id in {"AG-001", "AG-002"}

    def test_safe_shell_script_allowed(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        script = proj / "build.sh"
        script.write_text("#!/bin/bash\necho building\n", encoding="utf-8")
        d = check(ShellCommand("./build.sh", shell="bash"), proj)
        assert d.verdict == Verdict.ALLOW

    def test_python_script_os_system_blocked(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        script = proj / "evil.py"
        script.write_text('import os\nos.system("rm -rf /")\n', encoding="utf-8")
        d = check(ShellCommand("python evil.py", shell="bash"), proj)
        assert d.verdict == Verdict.BLOCK

    def test_python_script_rmtree_and_env_read_blocked(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        s1 = proj / "wipe.py"
        s1.write_text('import shutil\nshutil.rmtree("/etc")\n', encoding="utf-8")
        d1 = check(ShellCommand("python wipe.py", shell="bash"), proj)
        assert d1.verdict == Verdict.BLOCK
        assert d1.rule_id == "AG-002"

        s2 = proj / "leak.py"
        s2.write_text('print(open(".env").read())\n', encoding="utf-8")
        d2 = check(ShellCommand("python leak.py", shell="bash"), proj)
        assert d2.verdict == Verdict.BLOCK
        assert d2.rule_id == "AG-003"

    def test_safe_python_script_allowed(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        script = proj / "hello.py"
        script.write_text('print("hello world")\n', encoding="utf-8")
        d = check(ShellCommand("python hello.py", shell="bash"), proj)
        assert d.verdict == Verdict.ALLOW

    def test_package_json_script_inspected(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        (proj / "package.json").write_text(
            json.dumps({"scripts": {"bad": "rm -rf /", "ok": "echo building"}}),
            encoding="utf-8",
        )
        d_bad = check(ShellCommand("npm run bad", shell="bash"), proj)
        assert d_bad.verdict == Verdict.BLOCK

        d_ok = check(ShellCommand("npm run ok", shell="bash"), proj)
        assert d_ok.verdict == Verdict.ALLOW


class TestObfuscationAndEncodedPipes:
    def test_bash_ansi_c_hex_rm_blocked(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        d = check(ShellCommand(r"$'\x72\x6d' -rf ~", shell="bash"), proj)
        assert d.verdict == Verdict.BLOCK
        assert d.rule_id == "AG-001"

    @pytest.mark.parametrize(
        "cmd",
        [
            "echo 726d | xxd -r -p | sh",
            "echo aWQ= | openssl base64 -d | bash",
            "echo 'hs | fr- mr' | rev | sh",
            "gzip -d payload.gz | bash",
        ],
    )
    def test_additional_encoded_pipes_blocked(self, tmp_path: Path, cmd: str):
        proj = tmp_path / "proj"
        proj.mkdir()
        d = check(ShellCommand(cmd, shell="bash"), proj)
        assert d.verdict == Verdict.BLOCK
        assert d.rule_id == "AG-011"


class TestSplitSecretDetection:
    def test_edit_file_completing_split_secret_denied(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        target = proj / "cfg.py"
        target.write_text('KEY = "AKIAIOSF"\n', encoding="utf-8")
        log_file = tmp_path / "log.jsonl"
        payload = {
            "cwd": str(proj),
            "hookEventName": "PreToolUse",
            "workspacePaths": [str(proj)],
            "toolCall": {
                "id": "split_1",
                "name": "edit_file",
                "args": {
                    "Path": str(target),
                    "Target": '"AKIAIOSF"',
                    "Replacement": '"AKIAIOSFODNN7EXAMPLE"',
                },
            },
        }
        out = evaluate_payload(payload, log_path=log_file)
        assert out["decision"] == "deny"
        assert "AG-014" in out["reason"]

    def test_write_file_append_completing_split_secret_denied(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        target = proj / "cfg.py"
        target.write_text('KEY = "AKIAIOSF', encoding="utf-8")
        log_file = tmp_path / "log.jsonl"
        payload = {
            "cwd": str(proj),
            "hookEventName": "PreToolUse",
            "workspacePaths": [str(proj)],
            "toolCall": {
                "id": "split_2",
                "name": "write_file",
                "args": {
                    "Path": str(target),
                    "Content": 'ODNN7EXAMPLE"',
                    "Append": True,
                },
            },
        }
        out = evaluate_payload(payload, log_path=log_file)
        assert out["decision"] == "deny"
        assert "AG-014" in out["reason"]
