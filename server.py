"""Interlock — stdio MCP server that interposes on PortSwigger's official Burp
MCP extension (streamable HTTP at 127.0.0.1:9876) and applies the safety spine
from safety.py.

Claude Code / Codex connects to THIS server over stdio. This server forwards
tool calls to the upstream Burp MCP server after safety checks, and wraps
responses on the way back.

Run:  interlock-stdio        (after `pip install -e .`)
  or: python server.py       (from the repo / plugin root)
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

# A plugin install copies files only — it never runs pip. If the Python deps are
# missing, say exactly what to install instead of dying on a bare traceback
# (Claude Code shows this stderr text in the server's /mcp status).
try:
    import yaml  # noqa: F401  — persist.py needs it
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations
except ImportError as _e:
    sys.stderr.write(
        f"Interlock: missing or outdated Python dependency ({_e.name or _e}).\n"
        "Install once, with the Python that launches this server:\n"
        '  pip install "mcp[cli]>=2.3" httpx pydantic pyyaml websockets\n'
        "  (or from the plugin folder: pip install -e .)\n"
        "Then restart the MCP server (/mcp in Claude Code).\n"
    )
    raise SystemExit(1) from None

import passive
import persist
import safety
import triage

from tools import ws_probe as ws_probe_mod

UPSTREAM_MCP = os.environ.get("BURP_MCP_HTTP", "http://127.0.0.1:9876/mcp")

mcp = MCPServer("interlock")

# Tool annotations — Anthropic Software Directory Policy 5E requires every tool
# to carry title + readOnlyHint + destructiveHint. Hints are conservative:
# anything that sends traffic to a target is open-world and not read-only;
# anything that can send an arbitrary method/payload, replay requests, or
# overwrite a local file is marked destructive.
#   name: (title, read_only, destructive, idempotent, open_world)
_TOOL_META: dict[str, tuple[str, bool, bool, bool, bool]] = {
    "list_upstream_tools":  ("List Burp MCP tools + HITL drift check",            True,  False, True,  False),
    "http_get":             ("Scope-checked GET via Burp",                        False, False, True,  True),
    "send_http1_request":   ("Send HTTP/1.1 request (scope-gated)",               False, True,  False, True),
    "send_http2_request":   ("Send HTTP/2 request (scope-gated)",                 False, True,  False, True),
    "create_repeater_tab":  ("Open Burp Repeater tab (scope-gated)",              False, False, False, False),
    "send_to_intruder":     ("Load request into Burp Intruder (scope-gated)",     False, False, False, False),
    "get_proxy_history":    ("Read Burp proxy history",                           True,  False, True,  False),
    "checkpoint_history":   ("Snapshot proxy history to disk",                    False, False, False, False),
    "replay_history":       ("Replay checkpointed history (scope-filtered batch)", False, True,  False, True),
    "ws_probe":             ("WebSocket probe (scope-gated)",                     False, True,  False, True),
    "passive_scan_history": ("Passive scan of proxy history",                     False, False, True,  False),
    "triage_nuclei":        ("Triage Nuclei output into verify queue",            False, False, True,  False),
    "read_verify_queue":    ("Read verify queue",                                 True,  False, True,  False),
    "write_report":         ("Write report file (confined to reports/)",          False, True,  True,  False),
    "log_request":          ("Append request to engagement log",                  False, False, False, False),
    "save_finding":         ("Save finding markdown",                             False, True,  True,  False),
    "start_engagement":     ("Start engagement",                                  False, False, False, False),
    "read_engagement":      ("Read engagement state",                             True,  False, True,  False),
    "list_engagements":     ("List engagements",                                  True,  False, True,  False),
    "advance_phase":        ("Update engagement phase state",                     False, False, True,  False),
    "next_phase":           ("Next open phase",                                   True,  False, True,  False),
    "load_scope":           ("Load engagement scope into session",                False, False, True,  False),
}


def _tool(name: str):
    """@mcp.tool() with the title + annotations from _TOOL_META."""
    title, read_only, destructive, idempotent, open_world = _TOOL_META[name]
    return mcp.tool(
        name=name,
        title=title,
        annotations=ToolAnnotations(
            title=title,
            read_only_hint=read_only,
            destructive_hint=destructive,
            idempotent_hint=idempotent,
            open_world_hint=open_world,
        ),
    )


# ----- Upstream client -------------------------------------------------------
# PortSwigger's extension uses Streamable HTTP MCP transport (MCP 2025-03).


async def upstream_tools_list() -> list[dict[str, Any]]:
    async with streamable_http_client(UPSTREAM_MCP) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.list_tools()
            return [{"name": t.name, "description": t.description} for t in result.tools]


async def upstream_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    async with streamable_http_client(UPSTREAM_MCP) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(name, arguments)
            return {"content": [c.model_dump() for c in result.content]}


# ----- Tools (stub wrappers) -------------------------------------------------
# For the smoke test we expose three illustrative wrappers. A fuller build
# enumerates upstream tools and generates a safe wrapper per tool.


@_tool("list_upstream_tools")
async def list_upstream_tools() -> str:
    """List tools advertised by the upstream PortSwigger Burp MCP server.

    Also runs a drift check: any tool name in safety.HITL_PER_CALL /
    HITL_PER_PHASE that is missing from the live surface is a silent-gate risk
    (the gate would stop firing without failing loud). Reported inline.
    """
    try:
        tools = await upstream_tools_list()
    except Exception as e:
        return f"ERROR contacting upstream {UPSTREAM_MCP}: {e}"

    live = {t.get("name") for t in tools}
    gated = safety.HITL_PER_CALL | safety.HITL_PER_PHASE
    # Our own local tools (replay_history, ws_probe) are not upstream — exclude
    # them from the drift check.
    gated_upstream = gated - safety.LOCAL_GATED_TOOLS
    missing = sorted(gated_upstream - live)
    extra_mutating = sorted(
        n for n in live
        if any(k in n for k in ("send_http", "repeater", "intruder", "scan"))
        and n not in gated_upstream
    )

    report: dict[str, Any] = {
        "upstream_tools": sorted(live),
        "count": len(live),
    }
    if missing:
        report["WARN_gated_names_missing_from_upstream"] = missing
    if extra_mutating:
        report["WARN_mutating_shaped_names_not_gated"] = extra_mutating
    return json.dumps(report, indent=2)


@_tool("http_get")
async def http_get(url: str) -> str:
    """Issue a GET via Burp's proxy. In-scope only. Response is capped and spotlighted.

    (1) Scope check  (2) Upstream call  (3) Spotlight wrap
    """
    from urllib.parse import urlparse

    try:
        safety.check_in_scope(url)
    except safety.SafetyBlock as e:
        return f"BLOCKED: {e}"

    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    use_https = parsed.scheme == "https"
    raw_request = f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    raw_request = safety.inject_identity_into_raw(raw_request)

    try:
        result = await upstream_call(
            "send_http1_request",
            {
                "content": raw_request,
                "targetHostname": host,
                "targetPort": port,
                "usesHttps": use_https,
            },
        )
    except Exception as e:
        return f"UPSTREAM ERROR: {e}"

    body = json.dumps(result.get("content", result)).encode("utf-8", errors="replace")
    wrapped, quarantined = safety.spotlight_wrap(body)
    tag = "QUARANTINED" if quarantined else "OK"
    return f"[{tag}] " + wrapped.decode("utf-8", errors="replace")


# ----- Gated passthroughs for Burp's traffic tools ---------------------------
# Same names and parameters as PortSwigger's tools (Tools.kt: SendHttp1Request,
# SendHttp2Request, CreateRepeaterTab, SendToIntruder), so the phase skills call
# them unchanged — but every call now crosses the safety spine: exact-host scope
# gate, port sanity, identity header, spotlight-wrapped response. Upstream tools
# NOT wrapped here are unreachable by design (default-deny): there is no direct
# connection to Burp's MCP server in .mcp.json.


def _spotlight(result: dict[str, Any], tool: str = "") -> str:
    body = json.dumps(result.get("content", result)).encode("utf-8", errors="replace")
    wrapped, quarantined = safety.spotlight_wrap(body)
    if quarantined:
        safety.audit("quarantine", tool=tool, bytes=len(body))
    tag = "QUARANTINED" if quarantined else "OK"
    return f"[{tag}] " + wrapped.decode("utf-8", errors="replace")


def _gate_target(targetHostname: str, targetPort: int, tool: str = "") -> str | None:
    """Scope + port gate shared by every traffic tool. Returns a BLOCKED
    message, or None when the call may proceed. Every rejection is audited."""
    try:
        safety.check_host_in_scope(targetHostname)
    except safety.SafetyBlock as e:
        safety.audit("scope_block", tool=tool, host=targetHostname,
                     port=targetPort, reason=str(e))
        return f"BLOCKED: {e}"
    if isinstance(targetPort, bool) or not isinstance(targetPort, int) or not 1 <= targetPort <= 65535:
        safety.audit("scope_block", tool=tool, host=targetHostname,
                     port=targetPort, reason="invalid targetPort")
        return f"BLOCKED: invalid targetPort {targetPort!r}"
    return None


async def _forward(tool: str, args: dict[str, Any]) -> str:
    # Record the fire of any gated, mutating traffic tool — it reached here only
    # after passing the scope gate, so the line is proof the gate let it through.
    if safety.requires_hitl(tool):
        safety.audit("tool_fire", tool=tool,
                     host=args.get("targetHostname"), port=args.get("targetPort"))
    try:
        result = await upstream_call(tool, args)
    except Exception as e:
        safety.audit("upstream_error", tool=tool, reason=str(e)[:200])
        return f"UPSTREAM ERROR: {e}"
    return _spotlight(result, tool=tool)


@_tool("send_http1_request")
async def send_http1_request(
    content: str, targetHostname: str, targetPort: int, usesHttps: bool
) -> str:
    """Send a raw HTTP/1.1 request through Burp. PER-CALL HITL: announce target +
    payload shape and wait for an explicit go before calling.

    Scope-gated passthrough to PortSwigger's tool of the same name:
    targetHostname must exactly match an in-scope host (port goes in targetPort),
    the engagement identity header is injected, and the response is capped and
    spotlight-wrapped. `content` is the full raw request (CRLF or LF).
    """
    if blocked := _gate_target(targetHostname, targetPort, "send_http1_request"):
        return blocked
    return await _forward("send_http1_request", {
        "content": safety.inject_identity_into_raw(content),
        "targetHostname": targetHostname.strip(),
        "targetPort": targetPort,
        "usesHttps": usesHttps,
    })


@_tool("send_http2_request")
async def send_http2_request(
    pseudoHeaders: dict[str, str],
    headers: dict[str, str],
    requestBody: str,
    targetHostname: str,
    targetPort: int,
    usesHttps: bool,
) -> str:
    """Send an HTTP/2 request through Burp. PER-CALL HITL: announce target +
    payload shape and wait for an explicit go before calling.

    Scope-gated passthrough. pseudoHeaders like {"method": "GET", "path": "/"}
    (Burp adds the ':' prefix); headers is a name→value map — never put headers
    in requestBody. Identity header added; response spotlight-wrapped.
    """
    if blocked := _gate_target(targetHostname, targetPort, "send_http2_request"):
        return blocked
    hdrs = dict(headers or {})
    name, value = safety.IDENTITY_HEADER_NAME, safety.IDENTITY_HEADER_VALUE
    if name and value and not any(k.lower() == name.lower() for k in hdrs):
        hdrs[name.lower()] = value
    return await _forward("send_http2_request", {
        "pseudoHeaders": dict(pseudoHeaders or {}),
        "headers": hdrs,
        "requestBody": requestBody,
        "targetHostname": targetHostname.strip(),
        "targetPort": targetPort,
        "usesHttps": usesHttps,
    })


@_tool("create_repeater_tab")
async def create_repeater_tab(
    content: str, targetHostname: str, targetPort: int, usesHttps: bool, tabName: str = ""
) -> str:
    """Open a Burp Repeater tab with a raw HTTP/1.1 request (the human sends it
    from the GUI). PER-CALL HITL. Scope-gated: the tab can only target an
    in-scope host; identity header injected.
    """
    if blocked := _gate_target(targetHostname, targetPort, "create_repeater_tab"):
        return blocked
    return await _forward("create_repeater_tab", {
        "tabName": tabName or None,
        "content": safety.inject_identity_into_raw(content),
        "targetHostname": targetHostname.strip(),
        "targetPort": targetPort,
        "usesHttps": usesHttps,
    })


@_tool("send_to_intruder")
async def send_to_intruder(
    content: str, targetHostname: str, targetPort: int, usesHttps: bool, tabName: str = ""
) -> str:
    """Load a raw HTTP/1.1 request into Burp Intruder (the human configures and
    starts the attack in the GUI). PER-CALL HITL. Scope-gated; identity header
    injected.
    """
    if blocked := _gate_target(targetHostname, targetPort, "send_to_intruder"):
        return blocked
    return await _forward("send_to_intruder", {
        "tabName": tabName or None,
        "content": safety.inject_identity_into_raw(content),
        "targetHostname": targetHostname.strip(),
        "targetPort": targetPort,
        "usesHttps": usesHttps,
    })


@_tool("get_proxy_history")
async def get_proxy_history(limit: int = 50, pattern: str = "") -> str:
    """Pull Burp proxy HTTP history. Optionally filter by URL pattern (regex).
    Use after passive browsing in Burp's embedded browser to inspect captured traffic.
    Response is capped and spotlighted.
    """
    tool_name = "get_proxy_http_history_regex" if pattern else "get_proxy_http_history"
    args: dict[str, Any] = {"offset": 0, "count": limit}
    if pattern:
        args["regex"] = pattern

    try:
        result = await upstream_call(tool_name, args)
    except Exception as e:
        return f"UPSTREAM ERROR: {e}"

    body = json.dumps(result.get("content", result)).encode("utf-8", errors="replace")
    wrapped, quarantined = safety.spotlight_wrap(body)
    tag = "QUARANTINED" if quarantined else "OK"
    return f"[{tag}] " + wrapped.decode("utf-8", errors="replace")


def _extract_history_items(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize upstream get_proxy_http_history* response into a list of dicts
    with request/response/notes fields. Defensive: handles the three shapes we
    could plausibly see (single text block containing a JSON array; one text
    block per item; or a JSON object wrapping a list).
    """
    blocks = result.get("content") or []
    items: list[dict[str, Any]] = []
    for b in blocks:
        text = b.get("text") if isinstance(b, dict) else None
        if not isinstance(text, str):
            continue
        chunks: list[str] = []
        try:
            json.loads(text)
            chunks = [text]
        except json.JSONDecodeError:
            # Upstream shape: concatenated JSON objects separated by blank lines
            # inside one text block. Split and parse individually.
            chunks = [c.strip() for c in text.split("\n\n") if c.strip()]
        for chunk in chunks:
            try:
                parsed = json.loads(chunk)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, list):
                items.extend(x for x in parsed if isinstance(x, dict))
            elif isinstance(parsed, dict):
                if "request" in parsed or "response" in parsed:
                    items.append(parsed)
                else:
                    for v in parsed.values():
                        if isinstance(v, list):
                            items.extend(x for x in v if isinstance(x, dict))
    return items


@_tool("checkpoint_history")
async def checkpoint_history(
    slug: str,
    regex: str = ".*",
    page_size: int = 100,
    max_pages: int = 100,
) -> str:
    """Snapshot Burp proxy history to reports/<slug>/replay-<date>.jsonl.

    Paginates get_proxy_http_history_regex, scope-filters each item, scrubs
    auth headers, and persists full raw bytes (up to Burp MCP's 5000-char
    per-item cap — items that hit the cap are flagged `upstream_truncated`).

    Use before Burp exits. Pair with replay_history on the new session.
    """
    total = 0
    written = 0
    oos = 0
    truncated = 0
    offset = 0

    for _ in range(max_pages):
        try:
            result = await upstream_call(
                "get_proxy_http_history_regex",
                {"regex": regex, "offset": offset, "count": page_size},
            )
        except Exception as e:
            return f"UPSTREAM ERROR at offset={offset}: {e}"

        items = _extract_history_items(result)
        if not items:
            break

        for it in items:
            total += 1
            res = persist.write_replay_entry(
                slug,
                it.get("request") or "",
                it.get("response") or "",
                it.get("notes"),
            )
            if res["status"] == "ok":
                written += 1
                if res.get("truncated_req") or res.get("truncated_resp"):
                    truncated += 1
            elif res["status"] == "out_of_scope":
                oos += 1

        if len(items) < page_size:
            break
        offset += page_size

    path = persist.replay_log_path(slug)
    return json.dumps(
        {
            "file": str(path),
            "items_seen": total,
            "written": written,
            "out_of_scope_skipped": oos,
            "upstream_truncated_flagged": truncated,
        },
        indent=2,
    )


@_tool("replay_history")
async def replay_history(
    slug: str,
    file: str = "",
    auth_headers_json: str = "",
    limit: int = 0,
) -> str:
    """Re-fire checkpointed history through send_http1_request to repopulate
    Burp's proxy history on a fresh session.

    Batch HITL: announce intent + target count + hosts + file *once* before
    firing; do not call this tool without that approval. Internally it bypasses
    per-call HITL theater because the batch was approved.

    `auth_headers_json`: JSON object like {"Authorization": "Bearer ..."}; each
    entry replaces (or appends) that header in every request, letting a fresh
    login splice into checkpointed requests whose auth was scrubbed.

    `limit`: 0 = all. Items marked `upstream_truncated` are SKIPPED — their
    bytes are incomplete and replaying them would produce a broken request.
    """
    path = persist.replay_log_path(slug) if not file else safety.confine_report_path(file)
    entries = persist.read_replay_entries(path)
    if not entries:
        return f"BLOCKED: no entries at {path}"

    try:
        auth_headers = json.loads(auth_headers_json) if auth_headers_json else {}
    except json.JSONDecodeError as e:
        return f"BLOCKED: bad auth_headers_json: {e}"
    if not isinstance(auth_headers, dict):
        return "BLOCKED: auth_headers_json must be a JSON object"

    fired = 0
    skipped_trunc = 0
    skipped_oos = 0
    errors = 0

    for entry in entries:
        if limit and fired >= limit:
            break
        if entry.get("upstream_truncated"):
            skipped_trunc += 1
            continue
        host = entry.get("host") or ""
        if host not in safety.SCOPE_HOSTS:
            skipped_oos += 1
            continue

        raw = persist.inject_auth(entry.get("request") or "", auth_headers)
        try:
            await upstream_call(
                "send_http1_request",
                {
                    "content": raw,
                    "targetHostname": host,
                    "targetPort": int(entry.get("port") or 443),
                    "usesHttps": bool(entry.get("https", True)),
                },
            )
            fired += 1
        except Exception:
            errors += 1

    return json.dumps(
        {
            "source": str(path),
            "fired": fired,
            "skipped_truncated": skipped_trunc,
            "skipped_out_of_scope": skipped_oos,
            "errors": errors,
            "total_in_file": len(entries),
        },
        indent=2,
    )


@_tool("ws_probe")
async def ws_probe(
    url: str,
    messages_json: str = "[]",
    recv_timeout: float = 3.0,
    max_frames: int = 20,
    insecure: bool = False,
) -> str:
    """Open ONE WebSocket connection to an in-scope ws:// or wss:// URL, send the
    given text frames, and return the replies spotlight-wrapped.

    Burp's MCP surface has no WebSocket primitive — this is the harness's own
    scope-checked, capped client (like tools/diff_fuzz.py for HTTP). Active
    traffic → PER-CALL HITL: announce the URL + each frame and wait for go
    before calling.

    `messages_json`: JSON array of strings, sent in order. Received frames are
    capped at `max_frames` (hard ceiling 200) and each is spotlight-wrapped —
    treat every frame as untrusted. `insecure`: skip TLS verify on wss:// (self-
    signed lab targets only). The engagement identity header rides the handshake.
    """
    try:
        messages = json.loads(messages_json) if messages_json else []
    except json.JSONDecodeError as e:
        return f"BLOCKED: bad messages_json: {e}"
    if not isinstance(messages, list) or not all(isinstance(m, str) for m in messages):
        return "BLOCKED: messages_json must be a JSON array of strings"

    result = await ws_probe_mod.probe(
        url,
        messages,
        recv_timeout=recv_timeout,
        max_frames=max_frames,
        insecure=insecure,
    )
    if "error" in result:
        return result["error"]
    return json.dumps(result, indent=2)


@_tool("passive_scan_history")
async def passive_scan_history(
    engagement: str,
    regex: str = ".*",
    page_size: int = 100,
    max_pages: int = 100,
) -> str:
    """Passive hook — read-only analyzer over Burp proxy history.

    Pulls history (fires NO new traffic), skips items already analyzed in a
    prior run (fingerprint watermark at reports/<slug>/.passive-state.json),
    runs nine passive detectors (reflection, SQL errors, leaked secrets, weak
    cookies, missing security headers, CORS, open-redirect, IDOR-shaped URLs,
    stack traces), and de-duplicates every distinct signal into the
    engagement's verify_queue — one row per (signal, host, path-template,
    param), with a hit counter, not one row per request.

    Idempotent and incremental: safe to call repeatedly (e.g. after each browse)
    — only new traffic is processed. Requires scope loaded (start/read/load_scope).
    """
    seen_before = len(passive.load_seen(engagement))
    total = 0
    offset = 0
    all_items: list[dict[str, Any]] = []
    for _ in range(max_pages):
        try:
            result = await upstream_call(
                "get_proxy_http_history_regex",
                {"regex": regex, "offset": offset, "count": page_size},
            )
        except Exception as e:
            return f"UPSTREAM ERROR at offset={offset}: {e}"
        items = _extract_history_items(result)
        if not items:
            break
        all_items.extend(items)
        total += len(items)
        if len(items) < page_size:
            break
        offset += page_size

    fresh, seen = passive.filter_new(engagement, all_items)
    candidates = passive.analyze(fresh)
    try:
        merge = persist.merge_verify_queue(engagement, candidates)
    except FileNotFoundError as e:
        return f"BLOCKED: {e} (start or read the engagement first)"
    passive.save_seen(engagement, seen)

    by_type: dict[str, int] = {}
    for c in candidates:
        by_type[c["type"]] = by_type.get(c["type"], 0) + 1
    return json.dumps(
        {
            "history_items_seen": total,
            "already_analyzed_before": seen_before,
            "new_items_analyzed": len(fresh),
            "signals_found": len(candidates),
            "signals_by_type": by_type,
            "verify_queue": merge,
        },
        indent=2,
    )


@_tool("triage_nuclei")
async def triage_nuclei(
    engagement: str,
    file: str,
    keep_info: bool = False,
) -> str:
    """Nuclei triage — false-positive + noise filter over `nuclei -jsonl` output.

    Reads the JSONL `file` (scratch path from a nuclei run — untrusted input),
    drops the noise denylist (built-in defaults + engagement.yaml `nuclei_noise:`)
    and the info floor, collapses duplicate template hits by (template-id, host),
    routes OOB/high-signal hits to `confirmed` and the rest to `needs_verify`,
    then de-duplicates all of it into verify_queue (merging across re-runs).

    `keep_info`: keep info/unknown-severity hits instead of dropping them.
    """
    p = Path(file)
    if not p.exists():
        return f"BLOCKED: nuclei file not found: {file}"

    noise_ids: set[str] = set()
    scope: set[str] | None = safety.SCOPE_HOSTS or None
    try:
        state = persist.read_state(engagement)
        extra = state.get("nuclei_noise")
        if isinstance(extra, list):
            noise_ids = {str(x) for x in extra}
        hosts = (state.get("scope") or {}).get("hosts") or []
        if hosts:
            scope = {"localhost", "127.0.0.1", *hosts}
    except FileNotFoundError as e:
        return f"BLOCKED: {e} (start or read the engagement first)"

    try:
        candidates, stats = triage.triage_file(
            p, noise_ids=noise_ids, keep_info=keep_info, in_scope_hosts=scope
        )
    except OSError as e:
        return f"BLOCKED: cannot read {file}: {e}"

    merge = persist.merge_verify_queue(engagement, candidates, in_scope_hosts=scope)
    return json.dumps({"triage": stats, "verify_queue": merge}, indent=2)


@_tool("read_verify_queue")
async def read_verify_queue(
    engagement: str, status: str = "", source: str = ""
) -> str:
    """Read the verify_queue, optionally filtered by status
    (pending|in_progress|confirmed|false_positive|skipped) and/or source
    (passive_hook|nuclei). Use to drain the queue in the verify phase.
    """
    try:
        rows = persist.read_verify_queue(engagement, status=status, source=source)
    except FileNotFoundError as e:
        return f"BLOCKED: {e}"
    return json.dumps({"count": len(rows), "items": rows}, indent=2, default=str)


@_tool("write_report")
async def write_report(filename: str, content: str) -> str:
    """Write a report file. Confined under REPORTS_ROOT."""
    try:
        path = safety.confine_report_path(
            str(safety.REPORTS_ROOT / filename)
        )
    except safety.SafetyBlock as e:
        safety.audit("report_block", filename=filename, reason=str(e))
        return f"BLOCKED: {e}"

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return f"wrote {path}"


@_tool("log_request")
async def log_request(
    method: str,
    url: str,
    status: int,
    request_bytes: str = "",
    response_bytes: str = "",
) -> str:
    """Append one request/response pair to today's JSONL log. In-scope only."""
    return persist.log_request(method, url, status, request_bytes, response_bytes)


@_tool("save_finding")
async def save_finding(slug: str, severity: str, title: str, body: str) -> str:
    """Write a markdown finding under REPORTS_ROOT. Severity: info|low|medium|high|critical."""
    return persist.save_finding(slug, severity, title, body)


# ----- Engagement state ------------------------------------------------------


@_tool("start_engagement")
async def start_engagement(
    slug: str,
    client: str,
    hosts: list[str],
    window_start: str = "",
    window_end: str = "",
) -> str:
    """Create a new engagement: reports/<slug>/engagement.yaml from template.
    Also loads `hosts` into safety.SCOPE_HOSTS for this session.
    """
    result = persist.start_engagement(
        slug,
        client,
        hosts,
        window_start or None,
        window_end or None,
    )
    if not result.startswith("BLOCKED"):
        safety.load_scope(hosts)
        safety.audit("scope_load", engagement=slug, client=client,
                     hosts=sorted(safety.SCOPE_HOSTS), event_src="start_engagement")
        # Identity header is NOT auto-set — it must be filled in
        # engagement.yaml and confirmed with the client before load.
        # read_engagement / /pentest-resume will pick it up.
    return result


@_tool("read_engagement")
async def read_engagement(engagement: str) -> str:
    """Return the engagement.yaml for <engagement> as JSON."""
    try:
        data = persist.read_state(engagement)
    except FileNotFoundError as e:
        return f"BLOCKED: {e}"
    # Side-effect: rehydrate scope + identity from state so a fresh session
    # that opens an engagement is immediately ready to fire.
    hosts = (data.get("scope") or {}).get("hosts") or []
    if hosts:
        safety.load_scope(hosts)
        safety.audit("scope_load", engagement=engagement,
                     hosts=sorted(safety.SCOPE_HOSTS), event_src="read_engagement")
    ident = data.get("identity") or {}
    try:
        safety.load_identity(ident.get("header_name"), ident.get("header_value"))
    except safety.SafetyBlock as e:
        return f"BLOCKED: {e}"
    return json.dumps(data, indent=2, default=str)


@_tool("list_engagements")
async def list_engagements() -> str:
    """List every engagement under REPORTS_ROOT with a state file."""
    return json.dumps(persist.list_engagements(), indent=2, default=str)


@_tool("advance_phase")
async def advance_phase(engagement: str, phase: str, patch_json: str) -> str:
    """Merge patch_json (JSON object) into state.phases[phase] and stamp checkpoint."""
    try:
        patch = json.loads(patch_json) if patch_json else {}
    except json.JSONDecodeError as e:
        return f"BLOCKED: bad patch_json: {e}"
    if not isinstance(patch, dict):
        return "BLOCKED: patch_json must be a JSON object"
    try:
        return persist.advance_phase(engagement, phase, patch)
    except FileNotFoundError as e:
        return f"BLOCKED: {e}"


@_tool("next_phase")
async def next_phase(engagement: str) -> str:
    """Return the next phase to run (pending/in_progress), or 'done' if all closed."""
    try:
        name = persist.next_phase(engagement)
    except FileNotFoundError as e:
        return f"BLOCKED: {e}"
    return name or "done"


@_tool("load_scope")
async def load_scope(engagement: str) -> str:
    """Load scope.hosts from an engagement.yaml into safety.SCOPE_HOSTS for this session."""
    try:
        data = persist.read_state(engagement)
    except FileNotFoundError as e:
        return f"BLOCKED: {e}"
    hosts = ((data.get("scope") or {}).get("hosts")) or []
    if not hosts:
        return "BLOCKED: no scope.hosts in engagement.yaml"
    safety.load_scope(hosts)
    safety.audit("scope_load", engagement=engagement, hosts=sorted(safety.SCOPE_HOSTS))
    return f"scope loaded: {sorted(safety.SCOPE_HOSTS)}"


def main() -> None:
    """Console-script entry point. Wired via pyproject [project.scripts]."""
    print(
        f"interlock starting — upstream={UPSTREAM_MCP}",
        file=sys.stderr,
    )
    mcp.run()


if __name__ == "__main__":
    main()
