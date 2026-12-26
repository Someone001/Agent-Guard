# Changelog

All notable changes to AgentGuard are documented in this file.

## [0.1.0] - 2026-12-26

### Added
- **Decision engine** (`agentguard.check`) returning `ALLOW`, `ASK`, or `BLOCK` with rule ID, one-line reason, and safer alternative.
- **Bash and PowerShell parsers** handling chains, pipes, quotes, escapes, Windows backslashes, subshells, `VAR=val` tracking, `cd` tracking, `xargs`, `find -exec`, `eval`, and `echo`/`printf | sh`. Fail-safe `ASK` on parse errors or unexpected exceptions.
- **15 core safety rules (`AG-001`–`AG-015`)** plus `AG-INLINE`, `AG-PARSE`, and `AG-ERROR`.
- **Unoverridable `AG-010`** protecting AgentGuard source, config, logs, `.agents/hooks.json`, hook adapters, and blocking `agentguard uninstall` / `--audit`.
- **YAML configuration** (outside project folder only; missing/corrupt/in-project configs never loosen rules) with per-segment allowlists.
- **JSON Lines decision logger** (outside project folder) with secret masking; logging failures never alter verdicts.
- **Audit mode** controllable only by user config or explicit `--audit` CLI flag.
- **CLI**: `check`, `install`, `uninstall`, and `doctor` (per-project `.agents/hooks.json`, never global, refuses to overwrite corrupt JSON or other hooks).
- **Antigravity `PreToolUse` hook adapter** mapping `run_command` (checked under both bash and PowerShell parsers), `read_file`, `write_file`, and `edit_file` (single `Replacement` and `Edits` list forms). Unknown tools, missing/ambiguous `workspacePaths`, errors, and `ASK` verdicts return `force_ask`.
- **Tests & adversarial probes**: 214 passing pytest tests (2 Windows unprivileged symlink tests skipped) and 93/93 `probe.py` checks.
- **CI workflow** (`.github/workflows/test.yml`) for Windows and Linux.
- **Demo script** (`demo.py`) using fake data only.
