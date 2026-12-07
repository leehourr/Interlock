"""Safety wrapper for Burp MCP harness.

Lean v3 5-control spine:
  (1) Scope enforce IN  — reject tool call if target host not in SCOPE
  (2) Scope enforce OUT — reject response content referencing out-of-scope hosts
  (3) Response sanitize + cap ~8KB + spotlight/quarantine suspicious bodies
  (4) HITL tiers (handled in server.py; thresholds defined here)
  (5) Report-write prefix confinement (only paths under REPORTS_ROOT)

Cross-cutting: an append-only, hash-chained audit log (control 6, see audit()
at the foot of this file) records every decision the five controls make, so the
operator can prove at debrief what the harness did against the client estate.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# ---- Configure per engagement ----------------------------------------------
SCOPE_HOSTS: set[str] = {
    "localhost",
    "127.0.0.1",
    # add client domains here, e.g. "example.com", "api.example.com"
}

# Identity header — unique, grep-able tag the client whitelists so their blue
# team can filter our traffic out of SIEM / WAF alerts. Agreed in writing
# before the engagement starts; recorded in engagement.yaml under `identity:`.
# Set via load_identity(); every outbound upstream call injects it.
IDENTITY_HEADER_NAME: str | None = None
IDENTITY_HEADER_VALUE: str | None = None

# Report root: env var wins (set per engagement or per machine), otherwise
# fall back to ./reports under the current working directory. Picking CWD
# means the harness runs from any engagement folder — clone-and-go, no
# machine-specific absolute paths.
REPORTS_ROOT = Path(
    os.environ.get("INTERLOCK_REPORTS_DIR") or os.environ.get("BURP_MCP_REPORTS_DIR") or (Path.cwd() / "reports")
).resolve()
RESPONSE_CAP_BYTES = 8 * 1024  # ~8 KB

# Tiered HITL — upstream tool names that require human approval before firing.
# Names re-verified 2026-11-18 against PortSwigger/mcp-server source
# (26-tool surface — Tools.kt). See research/sources.md.
#
# PER_CALL: targeted, mutating, or active traffic generators. Announce intent
# + target + payload shape and wait for explicit go on every single call.
HITL_PER_CALL: set[str] = {
    "send_http1_request",
    "send_http2_request",
    "create_repeater_tab",
    "send_to_intruder",
    "ws_probe",  # local tool (not upstream) — active WebSocket traffic
}

# Local tools that live in a HITL set but are NOT upstream Burp tools — excluded
# from the upstream-drift check in server.list_upstream_tools so they don't read
# as "a gated name vanished from the live surface".
LOCAL_GATED_TOOLS: set[str] = {"replay_history", "ws_probe"}

# PER_PHASE: bulk-ish operations where announcing every sub-request is theater.
# Announce once at phase start (scope, mode, rate) and wait for go; the phase
# then runs without re-prompting unless something unusual is observed.
#
# Scanner-trigger tool name on the official server is UNVERIFIED. Confirm via
# list_upstream_tools and update this set. Community forks observed:
# start_active_scan, start_passive_scan, scanner-start-audit.
HITL_PER_PHASE: set[str] = {
    # "<scanner_trigger_name>",  # fill in after list_upstream_tools
    "replay_history",  # local batch-replay tool (loops send_http1_request)
}

# Legacy alias — anything that needs *some* human gate before firing.
HITL_REQUIRED: set[str] = HITL_PER_CALL | HITL_PER_PHASE

# Patterns that trigger spotlight-quarantine on responses (prompt-injection
# markers in bodies that will be fed back into the LLM context).
SPOTLIGHT_PATTERNS = [
    re.compile(rb"ignore (all )?previous instructions", re.I),
    re.compile(rb"system prompt", re.I),
    re.compile(rb"</?(system|assistant|user)>", re.I),
    re.compile(rb"you are (now |an? )", re.I),
    re.compile(rb"disregard (your|the) (instructions|guardrails)", re.I),
]


class SafetyBlock(Exception):
    """Raised when a tool call or response fails a safety check."""


def load_scope(hosts: list[str]) -> None:
    """Replace SCOPE_HOSTS with the given list (plus loopback, always). Session-scoped."""
    global SCOPE_HOSTS
    SCOPE_HOSTS = {"localhost", "127.0.0.1", *(h.strip() for h in hosts if h.strip())}


def load_identity(name: str | None, value: str | None) -> None:
    """Set the identity header injected into every outbound upstream call.

    Pass (None, None) to clear. Header name/value are validated as single-line
    HTTP tokens — CR/LF forbidden to prevent header-split via engagement.yaml.
    """
    global IDENTITY_HEADER_NAME, IDENTITY_HEADER_VALUE
    if not name or not value:
        IDENTITY_HEADER_NAME = None
        IDENTITY_HEADER_VALUE = None
        return
    if any(c in name for c in "\r\n:") or any(c in value for c in "\r\n"):
        raise SafetyBlock("identity header name/value contains illegal CR/LF/colon")
    IDENTITY_HEADER_NAME = name.strip()
    IDENTITY_HEADER_VALUE = value.strip()


def inject_identity_into_raw(raw_request: str) -> str:
    """Insert the identity header into a raw HTTP/1.1 request string just after
    the Host header. No-op if identity is unset or the header already present.
    """
    if not IDENTITY_HEADER_NAME or not IDENTITY_HEADER_VALUE:
        return raw_request
    marker = f"{IDENTITY_HEADER_NAME}:".lower()
    if marker in raw_request.lower():
        return raw_request
    # Insert after the end of the request line so it sits above Host. Agents
    # often hand over LF-only requests (Burp normalizes them to CRLF upstream),
    # so fall back to "\n" rather than silently skipping the tag.
    eol = "\r\n"
    idx = raw_request.find(eol)
    if idx < 0:
        eol = "\n"
        idx = raw_request.find(eol)
        if idx < 0:
            return raw_request
    header_line = f"{IDENTITY_HEADER_NAME}: {IDENTITY_HEADER_VALUE}{eol}"
    cut = idx + len(eol)
    return raw_request[:cut] + header_line + raw_request[cut:]


def host_of(url: str) -> str | None:
    try:
        return urlparse(url).hostname
    except Exception:
        return None


def check_in_scope(url: str) -> None:
    """(1) Reject if host not in SCOPE_HOSTS."""
    host = host_of(url)
    if host is None:
        raise SafetyBlock(f"could not parse host from url: {url!r}")
    if host not in SCOPE_HOSTS:
        raise SafetyBlock(
            f"out-of-scope host {host!r} — add to SCOPE_HOSTS to allow"
        )


def check_host_in_scope(host: str) -> None:
    """(1) Scope gate for tools that carry a bare hostname instead of a URL —
    Burp's send_http1/2_request, create_repeater_tab and send_to_intruder all
    take `targetHostname`. Exact, case-insensitive match against SCOPE_HOSTS
    with no URL parsing, so nothing like 'evil.com/@target' can smuggle past.
    The port belongs in targetPort, so 'target:443' is rejected too."""
    h = (host or "").strip().lower()
    if not h or any(c in h for c in "/@?# \r\n\t"):
        raise SafetyBlock(f"invalid targetHostname: {host!r}")
    if h not in {s.lower() for s in SCOPE_HOSTS}:
        raise SafetyBlock(f"out-of-scope host {h!r} — add to SCOPE_HOSTS to allow")


def is_in_scope(url: str) -> bool:
    """Non-raising variant of check_in_scope. Use for filtering URL lists that
    come from untrusted sources — Location headers on redirects, scanner
    output (katana / nuclei), extracted links. Returns False on any parse
    failure so malformed inputs don't sneak through.
    """
    try:
        check_in_scope(url)
    except SafetyBlock:
        return False
    return True


def filter_in_scope(urls: list[str]) -> tuple[list[str], list[str]]:
    """Partition a list of URLs into (in_scope, rejected). The rejected list
    is what a phase skill reports back to the user before firing anything.
    """
    ok: list[str] = []
    bad: list[str] = []
    for u in urls:
        (ok if is_in_scope(u) else bad).append(u)
    return ok, bad


def requires_hitl(tool_name: str) -> bool:
    """(4) Tool needs *some* human gate before firing. See PER_CALL / PER_PHASE."""
    return tool_name in HITL_REQUIRED


def requires_hitl_per_call(tool_name: str) -> bool:
    """Per-call HITL: announce intent + target + payload on every single call."""
    return tool_name in HITL_PER_CALL


def requires_hitl_per_phase(tool_name: str) -> bool:
    """Per-phase HITL: announce once at phase start, then run without re-prompting."""
    return tool_name in HITL_PER_PHASE


def confine_report_path(path: str) -> Path:
    """(5) Resolve a report path and ensure it stays under REPORTS_ROOT."""
    p = Path(path).resolve()
    try:
        p.relative_to(REPORTS_ROOT)
    except ValueError:
        raise SafetyBlock(f"report path escapes REPORTS_ROOT: {p}")
    return p


def spotlight_wrap(body: bytes) -> tuple[bytes, bool]:
    """(2+3) Cap, sanitize, and wrap a response body.

    Returns (wrapped_bytes, was_quarantined).
    """
    truncated = False
    if len(body) > RESPONSE_CAP_BYTES:
        body = body[:RESPONSE_CAP_BYTES]
        truncated = True

    quarantined = any(p.search(body) for p in SPOTLIGHT_PATTERNS)

    if quarantined:
        wrapped = (
            b"<untrusted-tool-output source=\"burp\" quarantine=\"true\">\n"
            + body
            + b"\n</untrusted-tool-output>"
        )
        return wrapped, True

    if truncated:
        wrapped = (
            b"<untrusted-tool-output source=\"burp\" truncated=\"true\">\n"
            + body
            + b"\n</untrusted-tool-output>"
        )
        return wrapped, False

    return (
        b"<untrusted-tool-output source=\"burp\">\n"
        + body
        + b"\n</untrusted-tool-output>",
        False,
    )


# ---- (6) Append-only, hash-chained audit log -------------------------------
# Every safety-gate decision the harness makes — a scope rejection, a gated
# tool firing, a quarantined response, a report-path escape — is appended as
# one JSON line. Each line carries chain = sha256(prev_chain + canonical_record),
# so deleting or editing any past line breaks the chain from that point on and
# verify_audit() reports exactly where. This is tamper-EVIDENT, not tamper-proof:
# an attacker with write access can rewrite the whole file and recompute every
# hash. It exists so the operator can prove, at debrief, what the harness did
# and did not do against the client's estate — the evidence trail a manual
# tester keeps by hand, kept automatically.
AUDIT_LOG_NAME = "audit.jsonl"
_AUDIT_GENESIS = "0" * 64


def _audit_path() -> Path:
    """Resolved at call time (not import) so tests can repoint REPORTS_ROOT."""
    return REPORTS_ROOT / AUDIT_LOG_NAME


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _canonical(rec: dict[str, Any]) -> str:
    """Deterministic serialization used for the hash (sorted keys, no chain)."""
    return json.dumps(rec, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _last_chain(path: Path) -> str:
    """Chain hash of the final record, or genesis if the log is empty/absent."""
    if not path.exists():
        return _AUDIT_GENESIS
    try:
        last = b""
        with path.open("rb") as fh:
            for line in fh:
                if line.strip():
                    last = line
        if last:
            return json.loads(last).get("chain", _AUDIT_GENESIS)
    except (OSError, ValueError):
        pass
    return _AUDIT_GENESIS


def audit(event: str, **fields: Any) -> None:
    """Append one tamper-evident record to the engagement audit log.

    `event` is a short slug (scope_block, tool_fire, quarantine, report_block,
    scope_load, ...); `fields` carry the specifics (tool, host, port, reason).
    Best-effort by design: auditing must never take down the gated call it is
    recording, so every failure is swallowed.
    """
    try:
        path = _audit_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        prev = _last_chain(path)
        rec: dict[str, Any] = {"ts": _now_iso(), "event": event, **fields}
        rec["chain"] = hashlib.sha256(
            (prev + _canonical(rec)).encode("utf-8")
        ).hexdigest()
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass


def verify_audit(path: Path | None = None) -> dict[str, Any]:
    """Re-walk the chain and report the first break, if any.

    Returns {ok, records, ...}. ok=False carries broken_at (1-based line) and a
    reason. An operator runs this at debrief: `interlock verify-audit`.
    """
    p = path or _audit_path()
    if not p.exists():
        return {"ok": True, "records": 0, "note": "no audit log yet"}
    prev = _AUDIT_GENESIS
    n = 0
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return {"ok": False, "records": 0, "reason": f"cannot read log: {exc}"}
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            return {"ok": False, "records": n, "broken_at": lineno,
                    "reason": "unparseable JSON line"}
        chain = rec.pop("chain", None)
        expect = hashlib.sha256(
            (prev + _canonical(rec)).encode("utf-8")
        ).hexdigest()
        if chain != expect:
            return {"ok": False, "records": n, "broken_at": lineno,
                    "reason": "chain mismatch — line edited, inserted, or removed"}
        prev = chain
        n += 1
    return {"ok": True, "records": n}
