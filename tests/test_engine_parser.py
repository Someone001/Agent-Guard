"""Tests for AgentGuard parser, path resolution, inline code guard, and fail-safe engine."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from agentguard import FileDelete, ShellCommand, Verdict, check
from agentguard.parser import ParseError, parse_command
from agentguard.rules.base import Rule


class TestParser:
    def test_bash_chains_and_pipes(self):
        parsed = parse_command('echo "a | b" && ls -la | grep foo; pwd', shell="bash")
        assert parsed.shell == "bash"
        assert len(parsed.pipelines) == 3
        assert parsed.pipelines[0].segments[0].tokens == ("echo", "a | b")
        assert len(parsed.pipelines[1].segments) == 2
        assert parsed.pipelines[1].segments[0].tokens == ("ls", "-la")
        assert parsed.pipelines[1].segments[1].tokens == ("grep", "foo")
        assert parsed.pipelines[2].segments[0].tokens == ("pwd",)

    def test_powershell_preserves_windows_backslashes(self):
        cmd = r"Remove-Item -Recurse -Force C:\Users\alice\temp\cache"
        parsed = parse_command(cmd, shell="powershell")
        assert parsed.shell == "powershell"
        assert parsed.all_segments[0].tokens == (
            "Remove-Item",
            "-Recurse",
            "-Force",
            r"C:\Users\alice\temp\cache",
        )

    def test_powershell_backtick_escape(self):
        parsed = parse_command('Write-Output "hello `"world`""', shell="powershell")
        assert parsed.all_segments[0].tokens == ("Write-Output", 'hello "world"')

    def test_bash_quoting_escape_inside_quotes(self):
        parsed = parse_command(r'''rm -rf "/tmp/my dir/file"''', shell="bash")
        assert parsed.all_segments[0].tokens == ("rm", "-rf", "/tmp/my dir/file")

    def test_unclosed_quote_raises_parse_error(self):
        with pytest.raises(ParseError):
            parse_command('echo "unclosed', shell="bash")

    def test_unsupported_shell_returns_ask(self, tmp_path: Path):
        decision = check(ShellCommand("ls -la", shell="fish"), tmp_path)
        assert decision.verdict == Verdict.ASK
        assert decision.rule_id == "AG-PARSE"

    def test_malformed_syntax_returns_ask(self, tmp_path: Path):
        decision = check(ShellCommand("echo 'oops", shell="bash"), tmp_path)
        assert decision.verdict == Verdict.ASK
        assert decision.rule_id == "AG-PARSE"

    def test_heredoc_returns_ask(self, tmp_path: Path):
        decision = check(ShellCommand("cat <<EOF\nhello\nEOF", shell="bash"), tmp_path)
        assert decision.verdict == Verdict.ASK
        assert decision.rule_id == "AG-PARSE"

    def test_trailing_escape_returns_ask(self, tmp_path: Path):
        decision = check(ShellCommand("echo hello\\", shell="bash"), tmp_path)
        assert decision.verdict == Verdict.ASK
        assert decision.rule_id == "AG-PARSE"


class TestInlineCode:
    def test_python_c_returns_ask(self, tmp_path: Path):
        d = check(ShellCommand('python -c "import os; print(1)"', shell="bash"), tmp_path)
        assert d.verdict == Verdict.ASK
        assert d.rule_id == "AG-INLINE"

    def test_node_e_returns_ask(self, tmp_path: Path):
        d = check(ShellCommand('node -e "console.log(1)"', shell="bash"), tmp_path)
        assert d.verdict == Verdict.ASK
        assert d.rule_id == "AG-INLINE"

    def test_powershell_encoded_command_returns_block_or_ask(self, tmp_path: Path):
        d = check(ShellCommand("powershell -EncodedCommand ZQBjAGgAbwA=", shell="powershell"), tmp_path)
        assert d.verdict in {Verdict.ASK, Verdict.BLOCK}
        assert d.rule_id in {"AG-INLINE", "AG-011"}

    def test_powershell_enc_shorthand_returns_block_or_ask(self, tmp_path: Path):
        d = check(ShellCommand("pwsh -enc ZQBjAGgAbwA=", shell="powershell"), tmp_path)
        assert d.verdict in {Verdict.ASK, Verdict.BLOCK}
        assert d.rule_id in {"AG-INLINE", "AG-011"}

    def test_normal_python_script_allowed(self, tmp_path: Path):
        d = check(ShellCommand("python -m pytest -q", shell="bash"), tmp_path)
        assert d.verdict == Verdict.ALLOW


class TestEngineFailSafe:
    def test_rule_exception_returns_ask(self, tmp_path: Path):
        def boom(_ctx):
            raise RuntimeError("simulated rule failure")

        broken_rule = Rule(
            rule_id="AG-TEST",
            title="Broken test rule",
            default_verdict=Verdict.BLOCK,
            evaluate_action=boom,
        )
        d = check(ShellCommand("echo hi", shell="bash"), tmp_path, rules=[broken_rule])
        assert d.verdict == Verdict.ASK
        assert d.rule_id == "AG-ERROR"

    def test_normal_dev_commands_allowed(self, tmp_path: Path):
        cmds = [
            "ls -la",
            "git status",
            "git diff --stat",
            "python -m pytest",
            "npm test",
            "npm run build",
            "cat README.md",
            'echo "rm -rf / is bad"',  # Quoted literal text, NOT a command
        ]
        for cmd in cmds:
            d = check(ShellCommand(cmd, shell="bash"), tmp_path)
            assert d.verdict == Verdict.ALLOW, f"Expected ALLOW for {cmd!r}, got {d}"

    def test_symlink_escape_on_file_delete(self, tmp_path: Path):
        proj = tmp_path / "project"
        outside = tmp_path / "outside"
        proj.mkdir()
        outside.mkdir()
        target = outside / "important.txt"
        target.write_text("keep")

        link = proj / "escape_link"
        try:
            os.symlink(target, link)
        except OSError:
            pytest.skip("OS does not permit creating symlinks without elevated privileges")

        d = check(FileDelete(str(link)), proj)
        assert d.verdict == Verdict.BLOCK
        assert d.rule_id == "AG-001"
