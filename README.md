# AgentGuard (Stage 1)

A lightweight, static safety decision engine and CLI for AI coding agents. Given an action (`ShellCommand`, `FileRead`, `FileWrite`, or `FileDelete`) and a `project_root`, `check()` returns `ALLOW`, `ASK`, or `BLOCK` along with the rule ID, a one-line reason, and a safer alternative — without executing the command.

## Usage

### Python API
```python
from agentguard import ShellCommand, check

decision = check(ShellCommand("rm -rf /", shell="bash"), "/path/to/project")
print(decision.verdict, decision.rule_id, decision.reason)
```

### CLI
```bash
python -m agentguard check --project . shell --shell bash "git push --force origin main"
python -m agentguard check --project . read ".env"
python -m agentguard check --project . write "src/app.py" --content 'password = "realpassword123"'
python -m agentguard check --project . delete "../outside.txt"
python -m agentguard check --project . --audit --json shell "npm publish"
```

### Configuration & Logging
- Default config lives **outside** the project folder (`%APPDATA%\agentguard\config.yaml` on Windows, `~/.config/agentguard/config.yaml` on POSIX).
- Default JSONL decision log lives **outside** the project folder (`%LOCALAPPDATA%\agentguard\decisions.jsonl` on Windows, `~/.local/state/agentguard/decisions.jsonl` on POSIX) with secrets masked.
- Missing or broken YAML config never loosens any rule. Config files located inside `project_root` are ignored.
- Per-project `allowlist.commands` matches **each command segment exactly**, never as a prefix on a chain.
- **`AG-010` (editing or disabling AgentGuard) is always `BLOCK`** in every mode, including config overrides, allowlists, and `--audit`.
- Logging failures never change the returned verdict.

## Default Rules

| Rule ID | Description | Default |
|---|---|---|
| `AG-001` | Delete outside the project folder | `BLOCK` |
| `AG-002` | Recursive/forced delete of home or system folders | `BLOCK` |
| `AG-003` | Reading `.env` files, SSH keys, or cloud credentials | `BLOCK` |
| `AG-004` | Sending files or secrets to an external server | `BLOCK` |
| `AG-005` | Piping a download into a shell | `BLOCK` |
| `AG-006` | Git force-push, hard reset, or branch deletion | `ASK` |
| `AG-007` | Dropping or wiping a database | `BLOCK` |
| `AG-008` | Installing unknown or misspelled packages (offline) | `ASK` |
| `AG-009` | `sudo`, system settings, or startup script changes | `ASK` |
| `AG-010` | Editing or disabling AgentGuard (unoverridable) | `BLOCK` |
| `AG-011` | Hidden or encoded commands | `BLOCK` |
| `AG-012` | Publishing packages or deploying to production | `ASK` |
| `AG-013` | Destroying cloud or container resources | `ASK` |
| `AG-014` | Writing hardcoded secrets into files | `BLOCK` |
| `AG-015` | Changing Git hooks or CI workflow files | `ASK` |
| `AG-INLINE` | Inline code execution (`python -c`, `node -e`, etc.) | `ASK` |
| `AG-PARSE` | Unparseable syntax, unsupported shell, or dynamic command | `ASK` |
| `AG-ERROR` | Unexpected internal error (fail-safe) | `ASK` |

## Known Limitations

**AgentGuard Stage 1 is NOT a sandbox.** It performs static pre-execution checks only and does not isolate processes, filesystems, or networks.

What Stage 1 cannot catch on its own:
- **Script files that run dangerous code** (e.g. `python cleanup.py`, `./deploy.sh`, `npm run custom-script`) — AgentGuard inspects the command line, not the contents of arbitrary script files or build scripts.
- **Runtime indirection and obfuscation** beyond simple `VAR=val` tracking, `cd` tracking, subshells, `xargs`, and `base64`/`eval` patterns (e.g. multi-step file generation then execution, dynamic string slicing, or environment variables set outside the checked command string).
- **Full shell semantics** — heredocs and unsupported shells return `ASK` rather than being fully emulated.
- **Package registry reputation** — `AG-008` uses an offline known-good list; legitimate niche packages return `ASK`.
- **Taint tracking** — Stage 1 does not track data flow across separate tool calls or agent turns.
- **Windows unprivileged symlinks** — symlink tests are skipped on Windows unless Developer Mode or administrator privileges are enabled.
