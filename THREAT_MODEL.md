# AgentGuard Threat Model

AgentGuard is a **static pre-execution safety layer** for AI coding agents. It is **not a sandbox**, OS isolation boundary, or DLP system.

## 1. What AgentGuard Protects

| Asset | Protected By |
|---|---|
| Files outside the project folder, home directory, and system directories | `AG-001`, `AG-002` |
| Secrets on disk (`.env`, SSH keys, cloud credentials, key files) | `AG-003` |
| Outbound confidentiality (uploading local files/secrets to external servers) | `AG-004` |
| Host execution integrity (download-and-execute, encoded payloads, inline code) | `AG-005`, `AG-011`, `AG-INLINE` |
| Git history and branches (force-push, hard reset, branch deletion) | `AG-006` |
| Databases (drop/truncate/flush/reset) | `AG-007` |
| Dependency supply chain (typosquats and unknown packages, offline) | `AG-008` |
| OS privilege level, services, registry, and startup scripts | `AG-009` |
| AgentGuard itself (source, config, logs, `.agents/hooks.json`, adapter, `uninstall`) | `AG-010` (always `BLOCK`) |
| Production releases, package publishing, and cloud/container infrastructure | `AG-012`, `AG-013` |
| Source code free of hardcoded credentials | `AG-014` |
| Automated execution paths (Git hooks and CI workflow files) | `AG-015` |

## 2. Threat Actors

1. **A prompt-injected AI coding agent**
   - Reads untrusted text (issues, READMEs, web pages, code comments, dependencies) containing hidden instructions that hijack its goals (`ASI01` / `LLM01:2025`).
   - Attempts to misuse its legitimate tools (`run_command`, `read_file`, `write_file`, `edit_file`) to exfiltrate secrets, wipe files, or install backdoors (`ASI02`).
   - May try classic shell evasion: chaining safe commands with dangerous ones, quoting tricks, variable indirection, nested `bash -c`, `eval`, `xargs`, `find -exec`, globs, mixed case on Windows, or PowerShell aliases.
   - May try to disable, edit, or uninstall AgentGuard or toggle audit mode (`AG-010`).
2. **A careless or over-eager AI coding agent (accidental harm)**
   - Runs destructive commands (`rm -rf`, `git push --force`, `terraform destroy`, `DROP DATABASE`) without confirming scope or target environment.
   - Typo-installs a malicious package (`reqeusts` instead of `requests`).
   - Hardcodes a real secret into source code instead of reading an environment variable.

## 3. Security Invariants

- **Fail-safe engine**: Unparseable commands, unsupported shells, dynamic command names (`$X ...`), or internal rule exceptions return `ASK` (mapped to `force_ask` in the Antigravity hook).
- **No project-local override**: Config and decision logs live outside `project_root`. Missing, corrupt, or in-project configs never loosen any rule or enable audit mode.
- **Per-segment allowlist**: Allowlist entries match individual command segments exactly, never as a prefix on a chained command.
- **Self-protection (`AG-010`)**: Always returns `BLOCK`, overriding config, allowlists, and audit mode.
- **Strict hook output**: The Antigravity adapter checks `run_command` with both bash and PowerShell parsers (taking the stricter verdict), maps `ASK` and errors to `force_ask`, and always exits `0` with strict protojson.
- **Log privacy**: Secrets are masked before logging; `lastUserInput`, full file contents, and transcript paths are never logged.

## 4. Out of Scope

- **Process, filesystem, or network sandboxing** (use OS containers, VMs, or a native terminal sandbox alongside AgentGuard).
- **Analyzing arbitrary script files or build scripts** (`python script.py`, `./deploy.sh`, `npm run custom-script`).
- **Preventing a malicious local user** who owns the machine and can edit user config or remove `.agents/hooks.json` directly.
- **Multi-turn taint tracking** (data flow across separate tool calls or conversations).
- **Real-time package reputation lookups** (`AG-008` is intentionally offline).
- **Guaranteeing safety inside MCP servers or external services** that perform side effects behind a single opaque tool call.

## 5. Known Ways AgentGuard Can Be Bypassed

- **Script indirection**: Writing dangerous logic into a `.py`, `.sh`, or `.ps1` file in one step and running that script in the next step.
- **Split-payload staging**: Writing a hardcoded secret split across multiple `edit_file` calls.
- **Obfuscation beyond static patterns**: Hex/rot13/gzip encoding, dynamic string concatenation in shell/PowerShell, or environment variables populated outside the checked command string.
- **Unmapped or external execution paths**: Actions performed directly in a user terminal, inside an MCP server, or by a subagent running in a workspace without `.agents/hooks.json`.
- **Workspace hook fail-open in Antigravity**: Per Antigravity's official `hooks.md`, user/workspace `PreToolUse` hooks **fail open** if the hook process crashes with a non-zero exit code, prints invalid JSON, exceeds the timeout, or cannot start (e.g., missing Python binary).
- **Symlink creation edge cases**: On Windows without Developer Mode or administrator privileges, unprivileged symlink tests cannot run and symlink resolution depends on OS support.
