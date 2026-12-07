# Security Policy — Interlock

Interlock is a safety wrapper, so a flaw in it can let traffic reach a host
that was never in scope. Reports are welcome and taken seriously.

## Design posture

Interlock adds enforcement; it does not remove it. The scope airlock, per-call
human-in-the-loop gate, auth-header scrub, and hash-chained audit log sit in
front of Burp and the free-stack CLIs. The plugin constrains what reaches a
target; it does not bypass, weaken, or evade the host agent's own guardrails or
sandbox.

Interlock connects only to a local Burp MCP server the operator runs
(`127.0.0.1:9876`); it does not own or designate targets. Scope is authorized by
the operator per engagement (`engagement.yaml`) and enforced default-deny, so
the harness never reaches a host the operator did not explicitly put in scope.

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on
<https://github.com/leehourr/interlock-pentest/security>.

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
