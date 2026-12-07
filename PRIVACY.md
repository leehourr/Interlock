# Privacy Policy — Interlock

_Last updated: 2026-12-07_

Interlock is a locally run plugin. It has no servers, accounts, or backend of
its own, and its author receives no data from it.

## What Interlock collects

Nothing is collected by or sent to the author, Anthropic, or any third-party
analytics service. Interlock contains no telemetry, tracking, or crash reporting.

## What Interlock processes, and where it goes

Interlock processes data only on your machine, as part of security tests you
start and approve:

- **HTTP and WebSocket traffic** between your machine and the target hosts you
  declare in scope, and Burp Suite's proxy history on your machine. This traffic
  can contain whatever the target application returns, including personal data
  held by that application.
- **Network destinations:** Burp Suite on `127.0.0.1`, the in-scope target
  hosts you choose, and — only if you use interactsh for out-of-band testing —
  the interactsh server you choose. Interlock sends no data anywhere else.
- **Your AI harness's model:** tool results (capped, ~8 KB per response) are
  returned to the agent harness you run Interlock in (for example Claude Code),
  which sends them to its model provider under that provider's own privacy terms.

## What Interlock stores, and for how long

Everything is stored locally under `reports/<engagement>/` on your machine:
engagement state, request logs, replay snapshots, and findings. Request logs
and replay snapshots strip authentication headers (`Authorization`, `Cookie`,
`Set-Cookie`, `X-API-Key`, `X-Auth-Token`, `Proxy-Authorization`).

Interlock also writes an append-only audit log, `audit.jsonl`, recording each
safety-gate decision: the event type, the tool name, the target host and port,
and the reason a call was blocked. It stores these decision records only — no
request or response bodies and no authentication material — and, like
everything else, never leaves your machine. `interlock verify-audit` checks its
integrity.

Interlock never deletes or uploads this data. You control retention: delete the
`reports/` folder when an engagement ends, in line with your client agreement.

## Children

Interlock is a professional security tool and is not intended for anyone under 18.

## Contact

Questions about this policy: open an issue at
<https://github.com/leehourr/interlock-pentest/issues>. Security vulnerabilities: see
[SECURITY.md](SECURITY.md).
