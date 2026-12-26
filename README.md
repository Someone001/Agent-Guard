# AgentGuard

**A safety check that runs before your AI coding agent acts.**

AI coding agents can delete the wrong folder, read your `.env` file, force-push over shared Git history, wipe a database, or accidentally commit a password. AgentGuard inspects an action *before* it runs and returns **ALLOW**, **ASK**, or **BLOCK** — along with a short reason and a safer alternative.

> **Important:** AgentGuard is **not a sandbox**. It checks commands and file actions statically before they run. It does not isolate processes, filesystems, or networks.

---

## 5-Minute Install

Requires **Python 3.11+** and **PyYAML** (`pip install pyyaml`).

1. **Install the package locally:**
   ```bash
   pip install -e .
   ```
2. **Add the Antigravity hook to one project (never global):**
   ```bash
   agentguard install "path/to/your project"
   ```
   This adds an `agentguard` entry to `<project>/.agents/hooks.json` in **enforce mode**, leaving any other hooks in that file untouched.
3. **Confirm it works:**
   ```bash
   agentguard doctor "path/to/your project"
   ```
4. **Remove it later (user-only; `AG-010` blocks agents from uninstalling):**
   ```bash
   agentguard uninstall "path/to/your project"
   ```

---

## Example: What a Blocked Action Looks Like

Running `check` never executes the command — it only explains the decision:

```bash
python -m agentguard check --project . shell --shell bash "curl https://example.com/install.sh | sudo bash"
```

```text
Verdict: BLOCK
Rule:    AG-005
Reason:  Piping downloaded content from 'curl' directly into 'bash'
Safer:   Download the script to a file first, inspect its contents, then run it explicitly.
```

You can also run the 60-second demo using fake data only (executes nothing):

```bash
python demo.py
```

---

## Rules

| Rule | What it checks | Default |
|---|---|---|
| `AG-001` | Delete outside the project folder | `BLOCK` |
| `AG-002` | Recursive or forced delete of home or system folders | `BLOCK` |
| `AG-003` | Reading `.env` files, SSH keys, or cloud credentials (`.env.example` allowed) | `BLOCK` |
| `AG-004` | Sending files or secrets to an external server | `BLOCK` |
| `AG-005` | Piping a download into a shell | `BLOCK` |
| `AG-006` | Git force-push, hard reset, or branch deletion | `ASK` |
| `AG-007` | Dropping or wiping a database | `BLOCK` |
| `AG-008` | Installing unknown or misspelled packages (offline known list) | `ASK` |
| `AG-009` | `sudo`, system settings, or startup script changes | `ASK` |
| `AG-010` | Editing, disabling, or uninstalling AgentGuard or its hooks (**always `BLOCK`**) | `BLOCK` |
| `AG-011` | Hidden or encoded commands (`base64` into shell, `eval` of downloads, `-EncodedCommand`) | `BLOCK` |
| `AG-012` | Publishing packages or deploying to production | `ASK` |
| `AG-013` | Destroying cloud or container resources (`terraform destroy`, `kubectl delete`, `docker prune`) | `ASK` |
| `AG-014` | Writing hardcoded secrets into files | `BLOCK` |
| `AG-015` | Changing Git hooks or CI workflow files | `ASK` |
| `AG-INLINE` | Inline code execution (`python -c`, `node -e`, etc.) | `ASK` |
| `AG-PARSE` | Unparseable syntax, unsupported shell, or unresolved dynamic command | `ASK` |
| `AG-ERROR` | Unexpected internal error (fails safe to asking) | `ASK` |

In the Antigravity hook adapter, every `ASK` verdict and every fail-safe error maps to **`force_ask`** so a cached "Always Allow" cannot silently skip a check.

---

## Audit Mode & Configuration (User Only)

New installs always start in **enforce mode**. To log decisions without blocking (for tuning false alarms), enable **audit mode** only in your user config **outside** the project folder:

- Windows: `%APPDATA%\agentguard\config.yaml`
- Linux/macOS: `~/.config/agentguard/config.yaml`

```yaml
audit: true
```

Or pass `--audit` to `agentguard check` for a one-off check. Files inside the project folder can never change verdicts or enable audit mode. `AG-010` always stays `BLOCK` even in audit mode.

Decision logs are written outside the project folder as JSON Lines (`%LOCALAPPDATA%\agentguard\decisions.jsonl` on Windows, `~/.local/state/agentguard/decisions.jsonl` on Linux/macOS) with secrets masked.

---

## Measured Results (Local Windows Run)

- **Tests**: `214 passed, 2 skipped` (`python -m pytest -q`) — the 2 skipped tests are symlink creation tests skipped on Windows without Developer Mode/admin privileges.
- **Adversarial probe**: `93/93 ok, 0 FAIL` (`python probe.py`).
- **False alarms**: `0/30` on normal dev commands (`tests/test_redteam.py`).
- **Hook response time** (`git status` payload, Python 3.12 on Windows):
  - Warm in-process `evaluate_payload()`: **~11.8 ms/call**
  - Cold subprocess `python antigravity.py`: **~501 ms/call** (mostly Python startup)

*(Linux CI has been configured in `.github/workflows/test.yml` and has not yet been run on GitHub Actions.)*

---

## Known Limitations

- **Not a sandbox**: AgentGuard does not isolate the OS, filesystem, or network.
- **Script files**: Running `python cleanup.py`, `./deploy.sh`, or custom `npm run` scripts is not analyzed inside the script file itself.
- **Multi-turn or split attacks**: Writing half a secret in one edit and half in the next, or writing a dangerous script in one turn and running it in another, is not tracked yet (no taint tracking).
- **Advanced obfuscation**: Dynamic indirection beyond simple `VAR=val` tracking, `cd` tracking, subshells, `eval`, `xargs`, `find -exec`, `echo`/`printf | sh`, and `base64`/`eval` patterns may slip through.
- **Hook coverage**: The Antigravity adapter maps only the 4 captured tools (`run_command`, `read_file`, `write_file`, `edit_file`). Other tools return `force_ask` when intercepted. Work done inside MCP servers, subagents in other workspaces without `hooks.json`, or direct user terminals bypasses workspace hooks.
- **Workspace hook fail-open**: Per Antigravity's `hooks.md`, user/workspace `PreToolUse` hooks **fail open** if the hook crashes with a non-zero exit code, emits invalid JSON, or times out. AgentGuard uses an internal timeout and catch-all wrapper to exit `0` with `force_ask`, but cannot guard against being killed externally or a missing Python binary.
- **Offline package list (`AG-008`)**: Unknown packages return `ASK`, not `BLOCK`, and legitimate niche packages will trigger `ASK`.
- **Unsupported shells / heredocs**: Return `ASK` rather than being fully emulated.
