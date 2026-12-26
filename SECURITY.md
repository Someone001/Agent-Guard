# Security Policy

AgentGuard is a **static pre-execution safety check**, not a sandbox. We take bypass reports seriously and appreciate responsible disclosure.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Reporting a Bypass or Vulnerability Privately

**Please do not open a public GitHub issue for an exploitable bypass or security vulnerability.**

Instead, report it privately using one of the following channels:

1. **GitHub Private Vulnerability Reporting** *(preferred when hosted on GitHub)*: open the repository's **Security** tab and click **Report a vulnerability**.
2. **Direct private contact**: if you received AgentGuard from a maintainer directly, send the report to that maintainer via their private contact channel.

*(Note: this repository does not yet publish a dedicated security email address.)*

## What to Include

Please include:
- The **rule ID** affected (e.g. `AG-003`, `AG-010`, or Antigravity hook adapter).
- The **minimal action/command** (using **fake data only** — no real keys, paths, or private payloads).
- The **shell** (`bash`, `powershell`, or Antigravity hook payload shape).
- The **actual verdict** returned vs. the **expected verdict**.
- AgentGuard version / commit SHA and OS + Python version.

## What to Expect

- We aim to acknowledge reports privately and reproduce them using `check()` only (never executing dangerous commands).
- Valid general bypasses are added as regression tests, fixed with general solutions (not exact-string special cases), or explicitly documented in `THREAT_MODEL.md` and `README.md` if out of scope for static analysis.
