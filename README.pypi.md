<!-- mcp-name: io.github.leehourr/interlock-pentest -->

# Interlock — MCP web-pentest harness

**Interlock is an engagement harness.** It straps Burp Suite and an open-source
scanner stack (Katana · Nuclei · interactsh · diff_fuzz) into one controlled rig
and drives them through a six-phase web-application pentest — with scope,
human-in-the-loop approval, and auth-scrubbing enforced on **every** call.

> **Scope: web applications only.** Interlock tests the HTTP/S application layer
> through Burp — the OWASP web surface. It is **not** a network/port scanner and
> does **not** cover infrastructure, Active Directory, cloud-configuration
> auditing, or binary analysis. A web app hosted in the cloud is in scope;
> auditing the cloud account is not. The boundary is inherited from Burp — a web
> proxy only sees HTTP(S).

It rides *inside* your agent (Claude Code, Codex, Cline, Cursor) as an MCP
server, adding the tools and the methodology without replacing the agent. The
name is the thesis: a safety **interlock** on an attack engine — nothing fires
until the scope and human-in-the-loop conditions are met.

> **Verify, don't exploit.** Every phase is written for safe probes —
> single-request checks, canary-based SSRF, reflected-XSS markers that don't
> execute privileged actions, SQLi probes that read error state rather than drop
> or exfiltrate data, auth tests that stop at proof-of-access. No destructive
> payloads, no exfiltration, no persistence, no lateral movement. "Find the bug,
> prove it exists, document the fix" — not red-team post-exploitation.

```
  your agent (Claude Code / Codex / Cline / Cursor)
        │  MCP (stdio)
        ▼
  ┌─────────────────────────────────────────────┐
  │  interlock-stdio  (server.py)                │
  │  ┌───────────────────────────────────────┐  │
  │  │  safety.py spine — EVERY call passes:  │  │
  │  │  scope · HITL · quarantine · confine · │  │
  │  │  auth-scrub · identity · audit-log     │  │
  │  └───────────────────────────────────────┘  │
  └───────┬───────────────────────────┬─────────┘
          │                           │
          ▼                           ▼
   Burp MCP (127.0.0.1:9876)   free stack (katana / nuclei /
          │                     interactsh / diff_fuzz)
          └───────────┬───────────────┘
                      ▼
            in-scope target(s) only
                      │
                      ▼
          reports/<slug>/  (engagement.yaml ·
          findings · hash-chained audit.jsonl)
```

## Safety spine

Every tool call — MCP or free-stack — passes through `safety.py`:

| Control | What it does |
|---------|--------------|
| Scope | Default-deny: rejects any host not in `engagement.yaml` `scope.hosts` (two layers — Python gate + CLI crawl-scope flags) |
| HITL | Gates every firing tool (`send_http1_request`, Repeater, Intruder, scanner triggers) behind an explicit human "go" |
| Quarantine | Wraps response bodies as untrusted; prompt-injection patterns tagged `quarantine="true"` |
| Confinement | All writes forced under `reports/` with path-traversal block |
| Auth scrub | Strips `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token` from logs |
| Identity | Injects `X-Pentest-ID: <company>/<slug>/<date>` on every outbound call so blue teams can filter you out of SIEM/WAF |
| Audit log | Appends every gate decision as one hash-chained JSON line; `interlock verify-audit` re-walks the chain and reports any edit / insert / delete — tamper-evident |

## Install

```bash
pip install interlock-pentest
```

This installs the MCP server and CLI (`interlock-stdio`, `interlock`). You also
need a running **Burp Suite** (Community is fine) with PortSwigger's **MCP
Server** extension enabled on `127.0.0.1:9876`, and Python 3.11+.

Register the server in any MCP client (`mcp.json`-style — Cursor, Cline, Claude
Desktop):

```json
{
  "mcpServers": {
    "interlock": {
      "command": "interlock-stdio",
      "env": { "BURP_MCP_HTTP": "http://127.0.0.1:9876/mcp" }
    }
  }
}
```

**Claude Code** users get the full `/pentest-*` slash-command workflow via the
plugin instead:

```bash
claude plugin marketplace add leehourr/interlock-pentest
claude plugin install interlock@leehourr
```

Optional scanner-depth passes need the Go CLIs (Katana, Nuclei, interactsh);
core tools work without them. Full install matrix and the cross-harness brief
are in the repo.

## The six phases

`start → recon → auth → access → inject → roundout → report` — each a step that
reads and writes `reports/<slug>/engagement.yaml` as the single source of truth,
so a fresh session resumes mid-engagement with `/pentest-resume <slug>`. Recon
is passive; every active phase is scope- and HITL-gated. Report assembles
per-finding markdown into a draft. 22 MCP tools across the phases.

## Authorized use only

Interlock is for **authorized** security testing: targets you own, or have
written permission to test, and deliberately vulnerable labs such as OWASP Juice
Shop. The scope airlock and per-call gates enforce *your* declared scope — they
do not establish that you are allowed to test it. That part is on you.

## Full documentation

Everything — phase walkthroughs, the free-stack rationale, persistence/resume
model, privacy and security disclosures, and the cross-harness setup — lives in
the repository:

- **Repo:** <https://github.com/leehourr/interlock-pentest>
- **Cross-harness brief:** <https://github.com/leehourr/interlock-pentest/blob/main/AGENTS.md>
- **Privacy:** <https://github.com/leehourr/interlock-pentest/blob/main/PRIVACY.md>
- **Security:** <https://github.com/leehourr/interlock-pentest/blob/main/SECURITY.md>

## License

MIT © Leang Lyhour
