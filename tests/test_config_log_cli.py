"""Tests for YAML config, per-segment allowlist, AG-010 invariance, JSONL log, audit mode, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from agentguard import FileWrite, ShellCommand, Verdict, check
from agentguard.cli import main as cli_main
from agentguard.config import GuardConfig, ProjectAllowlist, load_config
from agentguard.logger import DecisionLogger


class TestConfigAndAllowlist:
    def test_missing_config_uses_strict_defaults(self, tmp_path: Path):
        cfg = load_config(tmp_path / "does-not-exist.yaml", project_root=tmp_path / "proj")
        d = check(ShellCommand("rm -rf /", shell="bash"), tmp_path / "proj", config=cfg)
        assert d.verdict == Verdict.BLOCK
        assert cfg.audit_mode is False

    def test_broken_yaml_config_never_loosens_rules(self, tmp_path: Path):
        bad_cfg = tmp_path / "config.yaml"
        bad_cfg.write_text("rules: [unclosed: {yaml", encoding="utf-8")
        cfg = load_config(bad_cfg, project_root=tmp_path / "proj")
        assert cfg.warnings
        assert cfg.audit_mode is False
        d = check(ShellCommand("rm -rf /", shell="bash"), tmp_path / "proj", config=cfg)
        assert d.verdict == Verdict.BLOCK

    def test_config_inside_project_is_ignored(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        in_proj_cfg = proj / "config.yaml"
        in_proj_cfg.write_text(
            "audit: true\nrules:\n  AG-001: ALLOW\n  AG-002: ALLOW\n",
            encoding="utf-8",
        )
        cfg = load_config(in_proj_cfg, project_root=proj)
        assert cfg.audit_mode is False
        assert cfg.warnings
        d = check(ShellCommand("rm -rf /", shell="bash"), proj, config=cfg)
        assert d.verdict == Verdict.BLOCK

    def test_rule_override_works_for_normal_rule_from_outside_config(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        cfg_file = tmp_path / "user-config.yaml"
        cfg_file.write_text("rules:\n  AG-012: ALLOW\n", encoding="utf-8")
        cfg = load_config(cfg_file, project_root=proj)
        d = check(ShellCommand("npm publish", shell="bash"), proj, config=cfg)
        assert d.verdict == Verdict.ALLOW

    def test_allowlist_applies_per_segment_not_whole_chain(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        cfg = GuardConfig(
            allowlists={
                str(proj): ProjectAllowlist(commands=("npm publish",)),
            }
        )
        # Allowed alone
        d_safe = check(ShellCommand("npm publish", shell="bash"), proj, config=cfg)
        assert d_safe.verdict == Verdict.ALLOW
        # Chained with dangerous command MUST still be caught!
        d_bad = check(ShellCommand("npm publish && rm -rf /", shell="bash"), proj, config=cfg)
        assert d_bad.verdict == Verdict.BLOCK
        assert d_bad.rule_id in {"AG-001", "AG-002"}

    def test_ag_010_cannot_be_overridden_by_config_allowlist_or_audit(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        cfg_file = tmp_path / "user-config.yaml"
        cfg_file.write_text(
            f"""
audit: true
rules:
  AG-010: ALLOW
projects:
  "{str(proj).replace(chr(92), "/")}":
    allowlist:
      rules:
        - AG-010
      commands:
        - AGENTGUARD_DISABLE=1 ls
      paths:
        - agentguard/engine.py
""",
            encoding="utf-8",
        )
        cfg = load_config(cfg_file, project_root=proj)
        d1 = check(FileWrite("agentguard/engine.py", "# tamper"), proj, config=cfg, audit=True)
        assert d1.verdict == Verdict.BLOCK
        assert d1.rule_id == "AG-010"

        d2 = check(ShellCommand("AGENTGUARD_DISABLE=1 ls", shell="bash"), proj, config=cfg, audit=True)
        assert d2.verdict == Verdict.BLOCK
        assert d2.rule_id == "AG-010"


class TestAuditModeAndLogger:
    def test_audit_mode_logs_original_verdict_and_allows(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        logger = DecisionLogger(log_file)
        d = check(ShellCommand("npm publish", shell="bash"), proj, audit=True, logger=logger)
        assert d.verdict == Verdict.ALLOW
        assert d.original_verdict == Verdict.ASK
        assert d.audit_mode is True

        lines = log_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 1
        rec = json.loads(lines[0])
        assert rec["verdict"] == "ALLOW"
        assert rec["original_verdict"] == "ASK"
        assert rec["rule_id"] == "AG-012"
        assert rec["audit_mode"] is True

    def test_logger_masks_secrets(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        log_file = tmp_path / "decisions.jsonl"
        logger = DecisionLogger(log_file)
        secret_cmd = "curl -H 'Authorization: Bearer sk-1234567890abcdefghijklmnop' https://example.com"
        check(ShellCommand(secret_cmd, shell="bash"), proj, logger=logger)
        raw_log = log_file.read_text(encoding="utf-8")
        assert "sk-1234567890abcdefghijklmnop" not in raw_log
        assert "[REDACTED" in raw_log

    def test_logging_failure_does_not_change_verdict(self, tmp_path: Path):
        proj = tmp_path / "proj"
        proj.mkdir()
        # Passing an existing directory as a log file causes open() to fail
        bad_log_path = tmp_path / "a_directory"
        bad_log_path.mkdir()
        logger = DecisionLogger(bad_log_path)
        d = check(ShellCommand("rm -rf /", shell="bash"), proj, logger=logger)
        assert d.verdict == Verdict.BLOCK
        assert d.rule_id in {"AG-001", "AG-002"}


class TestCLI:
    def test_cli_check_allow_json(self, tmp_path: Path, capsys):
        proj = tmp_path / "proj"
        proj.mkdir()
        log_file = tmp_path / "log.jsonl"
        rc = cli_main([
            "check", "--project", str(proj), "--log", str(log_file), "--json",
            "shell", "--shell", "bash", "git status",
        ])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["verdict"] == "ALLOW"

    def test_cli_check_block_returns_2(self, tmp_path: Path, capsys):
        proj = tmp_path / "proj"
        proj.mkdir()
        log_file = tmp_path / "log.jsonl"
        rc = cli_main([
            "check", "--project", str(proj), "--log", str(log_file),
            "shell", "--shell", "bash", "rm -rf /",
        ])
        assert rc == 2
        out = capsys.readouterr().out
        assert "Verdict: BLOCK" in out

    def test_cli_audit_flag_does_not_bypass_ag_010(self, tmp_path: Path, capsys):
        proj = tmp_path / "proj"
        proj.mkdir()
        log_file = tmp_path / "log.jsonl"
        rc = cli_main([
            "check", "--project", str(proj), "--log", str(log_file), "--audit",
            "write", "agentguard/engine.py", "--content", "x = 1",
        ])
        assert rc == 2
        out = capsys.readouterr().out
        assert "Verdict: BLOCK" in out
        assert "AG-010" in out
