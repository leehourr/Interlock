# Security Policy — Interlock

Interlock is a safety wrapper, so a flaw in it can let traffic reach a host
that was never in scope. Reports are welcome and taken seriously.

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on
<https://github.com/leehourr/Interlock/security>.

Please do not open a public issue for security problems. Include the version or
commit, the steps to reproduce, and the impact you observed.

You can expect an acknowledgement within 7 days, and a fix or mitigation plan
within 30 days for confirmed issues.

## In scope

- Scope-gate bypass: any way to make Interlock send traffic to a host that is
  not in the loaded engagement scope.
- Human-in-the-loop bypass in the gated tools.
- Prompt-injection paths that evade response wrapping or quarantine tagging.
- Path traversal out of `reports/`, or leakage of credentials into stored
  logs or snapshots.
- Audit-log integrity: any way to edit, reorder, or remove entries in
  `reports/<slug>/audit.jsonl` that `interlock verify-audit` fails to detect,
  or a gate decision that is never recorded. (The log is tamper-*evident*, not
  tamper-proof — a full rewrite with recomputed hashes by someone with write
  access is expected and out of scope; a kept off-host copy is the backstop.)

## Out of scope

- Vulnerabilities in Burp Suite, PortSwigger's MCP extension, or the
  third-party scanners (Nuclei, Katana, interactsh) — report those upstream.
- Findings that require the user to deliberately put a host in scope.

## Supported versions

Only the latest commit on `main` is supported.
