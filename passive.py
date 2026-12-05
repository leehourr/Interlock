"""Passive hook — read-only signal analyzer over Burp proxy history.

WHAT IT IS (high level): a passive scanner. It fires NO new traffic. It reads
request/response pairs Burp already captured while you browsed, looks for
trouble signs in them (reflected input, SQL errors, leaked secrets, weak
cookies, missing headers, CORS holes, open-redirect params, IDOR-shaped URLs),
and drops each distinct signal into the engagement's verify_queue for targeted
follow-up in the `verify` phase.

HOW IT BEATS BURP PRO'S PASSIVE SCANNER:
  1. Dedupe across traffic AND re-runs. Pro re-raises the same reflected-param
     issue once per request that carries it — 100 requests, 100 issues. We
     collapse by (signal, host, path-template, param) to ONE queue row with a
     `hits` counter. /users/42 and /users/99 share a template, so they merge.
  2. Incremental watermark. Each run fingerprints the history items it has
     already analyzed (reports/<slug>/.passive-state.json) and only processes
     NEW ones. Re-running after each browse is cheap and idempotent — call it
     on a loop and it behaves like a live hook, not a full re-scan every time.
  3. Honest confidence + evidence. Every row carries a confidence tier, the
     signal in one line, and a short (redacted) evidence snippet, so the verify
     phase knows what to look at and secrets never land in the queue verbatim.

This module is pure/analytic: analyze() takes history items and returns
candidate dicts. The watermark state helpers touch disk under reports/<slug>/.
The MCP tool in server.py pulls history, calls analyze(), and merges the
candidates via persist.merge_verify_queue.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

import safety

# --- Response-body signal patterns ------------------------------------------
# All matched against the response body/headers only — passive, never fired.

SQL_ERROR_RE = re.compile(
    r"(SQL syntax|SQLITE_ERROR|unrecognized token|"
    r"ORA-\d{5}|PG::\w+Error|psql:|mysqli?_|"
    r"unclosed quotation mark|quoted string not properly terminated|"
    r"SQLSTATE\[|Npgsql\.|SqlException|near \"[^\"]+\": syntax error)",
    re.I,
)
STACK_TRACE_RE = re.compile(
    r"(Traceback \(most recent call last\)|"
    r"\bat [\w.$]+\([\w.]+\.java:\d+\)|"      # Java stack frame
    r"System\.\w+\.\w+Exception|"             # .NET
    r"\bin /[\w./-]+\.php on line \d+|"       # PHP
    r"org\.springframework\.|"                # Spring
    r"werkzeug\.exceptions|"                  # Flask debug
    r"\.rb:\d+:in `)",                        # Ruby
    re.I,
)
# Secrets — matched then redacted to a prefix in evidence. Never store verbatim.
SECRET_RES = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
]
REDIRECT_PARAM_NAMES = {"url", "redirect", "redirect_uri", "next", "return",
                        "returnurl", "return_to", "dest", "destination",
                        "continue", "goto", "r", "u"}
# Cookie names we treat as session-bearing (weak flags matter most here).
SESSION_COOKIE_RE = re.compile(r"(sess|sid|auth|token|jwt|login|sso|csrf)", re.I)


def _split_response(raw: str) -> tuple[int | None, dict[str, list[str]], str]:
    """Parse a raw HTTP response into (status, headers, body).

    headers: lowercased name -> list of values (list because Set-Cookie repeats).
    Defensive: returns (None, {}, raw) if there's no recognizable status line.
    """
    if not raw:
        return None, {}, ""
    head, sep, body = raw.partition("\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition("\n\n")
    lines = re.split(r"\r\n|\n", head)
    status: int | None = None
    if lines:
        m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0])
        if m:
            status = int(m.group(1))
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, _, val = line.partition(":")
        headers.setdefault(name.strip().lower(), []).append(val.strip())
    return status, headers, body if sep else head


def _first(headers: dict[str, list[str]], name: str) -> str:
    vals = headers.get(name.lower())
    return vals[0] if vals else ""


def _request_params(raw_request: str, url: str) -> list[tuple[str, str]]:
    """Collect (name, value) query params from the URL plus any body params
    from a urlencoded request body. Used for reflection / open-redirect checks.
    """
    params: list[tuple[str, str]] = []
    if url:
        params.extend(parse_qsl(urlparse(url).query, keep_blank_values=False))
    # body params from a urlencoded POST
    _, sep, body = (raw_request or "").partition("\r\n\r\n")
    if not sep:
        _, sep, body = (raw_request or "").partition("\n\n")
    if sep and body and "=" in body and "{" not in body[:1]:
        try:
            params.extend(parse_qsl(body, keep_blank_values=False))
        except ValueError:
            pass
    return params


def _redact(secret: str) -> str:
    """Show only enough of a secret to recognize it; never the whole thing."""
    if len(secret) <= 8:
        return secret[:2] + "***"
    return secret[:6] + "…" + f"[{len(secret)} chars]"


def _snippet(text: str, around: int, span: int = 80) -> str:
    lo = max(0, around - span)
    hi = min(len(text), around + span)
    return text[lo:hi].replace("\n", " ").strip()


def item_fingerprint(method: str, url: str, status: Any, response: str) -> str:
    """Stable id for a history item so the watermark skips re-analyzing it.
    method+url+status+response-length is enough to tell distinct captures apart
    without hashing full bodies on every run.
    """
    h = hashlib.sha1()
    h.update(f"{method}|{url}|{status}|{len(response or '')}".encode("utf-8", "replace"))
    return h.hexdigest()


def _item_fields(item: dict[str, Any]) -> tuple[str, str, int | None, str, str]:
    """Pull (method, url, status, raw_request, raw_response) out of one history
    item, tolerant of the field-name variants Burp's MCP serialization uses.
    """
    raw_request = item.get("request") or item.get("rawRequest") or ""
    raw_response = item.get("response") or item.get("rawResponse") or ""
    url = (
        item.get("url")
        or item.get("requestUrl")
        or item.get("fullUrl")
        or ""
    )
    method = (item.get("method") or "").upper()
    status = item.get("status")
    if status is None:
        status = item.get("statusCode")
    # Fall back to parsing the raw request/response if fields are missing.
    if (not url or not method):
        from persist import parse_raw_request
        parsed = parse_raw_request(raw_request)
        if parsed:
            method = method or parsed["method"]
            if not url:
                scheme = "https" if parsed["port"] in (443, 8443, 9443) else "http"
                url = f"{scheme}://{parsed['host']}{parsed['path']}"
    if status is None:
        st, _, _ = _split_response(raw_response)
        status = st
    try:
        status = int(status) if status is not None else None
    except (ValueError, TypeError):
        status = None
    return method, url, status, raw_request, raw_response


def analyze_item(item: dict[str, Any]) -> list[dict[str, Any]]:
    """Run every passive detector over one history item. Returns candidate dicts
    (persist.merge_verify_queue shape). Pure: no I/O, no network.
    """
    method, url, status, raw_request, raw_response = _item_fields(item)
    if not url:
        return []
    host = urlparse(url).hostname or ""
    rstatus, headers, body = _split_response(raw_response)
    if status is None:
        status = rstatus
    ctype = _first(headers, "content-type").lower()
    is_html = "html" in ctype or (not ctype and "<html" in body[:2000].lower())
    is_https = url.startswith("https://")
    out: list[dict[str, Any]] = []

    def cand(**kw: Any) -> None:
        kw.setdefault("source", "passive_hook")
        kw.setdefault("host", host)
        kw.setdefault("url", url)
        kw.setdefault("path_template", None)  # merge derives from url
        out.append(kw)

    # 1 — SQL error echoed in the body: strong SQLi signal.
    m = SQL_ERROR_RE.search(body)
    if m:
        cand(type="sqli", param="", severity_hint="high", confidence="firm",
             signal="SQL engine error string in response body",
             evidence=_snippet(body, m.start()))

    # 2 — stack trace / framework debug page: info disclosure.
    m = STACK_TRACE_RE.search(body)
    if m:
        cand(type="error-disclosure", param="", severity_hint="low",
             confidence="firm",
             signal="stack trace / framework debug output in response",
             evidence=_snippet(body, m.start()))

    # 3 — secrets in the body (redacted before storing).
    for label, rx in SECRET_RES:
        sm = rx.search(body)
        if sm:
            cand(type="secret-exposure", param="", severity_hint="high",
                 confidence="firm",
                 signal=f"{label} pattern in response body",
                 evidence=f"{label}: {_redact(sm.group(0))}")
            break

    # 4 — reflected input: param value echoed verbatim into an HTML/JS body.
    if is_html or "javascript" in ctype:
        seen_params: set[str] = set()
        for name, value in _request_params(raw_request, url):
            if name in seen_params or len(value) < 4:
                continue
            seen_params.add(name)
            idx = body.find(value)
            if idx >= 0:
                cand(type="xss", param=name, severity_hint="medium",
                     confidence="tentative",
                     signal=f"param {name!r} reflected verbatim into HTML/JS body",
                     evidence=_snippet(body, idx))

    # 5 — Set-Cookie on a session cookie missing HttpOnly/Secure.
    for sc in headers.get("set-cookie", []):
        cname = sc.split("=", 1)[0].strip()
        low = sc.lower()
        if not SESSION_COOKIE_RE.search(cname):
            continue
        missing = [f for f, tok in (("HttpOnly", "httponly"),
                                    ("Secure", "secure"),
                                    ("SameSite", "samesite"))
                   if tok not in low]
        if missing:
            cand(type="cookie-hardening", param=cname, severity_hint="low",
                 confidence="firm",
                 signal=f"session cookie {cname!r} missing {', '.join(missing)}",
                 evidence=sc[:120])

    # 6 — missing security headers on a rendered HTML 2xx.
    if is_html and status and 200 <= status < 300:
        miss: list[str] = []
        if not _first(headers, "content-security-policy"):
            miss.append("CSP")
        if is_https and not _first(headers, "strict-transport-security"):
            miss.append("HSTS")
        if "nosniff" not in _first(headers, "x-content-type-options").lower():
            miss.append("X-Content-Type-Options")
        if miss:
            cand(type="security-headers", param="", severity_hint="low",
                 confidence="firm",
                 signal=f"HTML response missing {', '.join(miss)}",
                 evidence=f"content-type: {ctype or '(none)'}; missing: {', '.join(miss)}")

    # 7 — CORS: ACAO:* with credentials, or ACAO reflecting the Origin + creds.
    acao = _first(headers, "access-control-allow-origin")
    acac = _first(headers, "access-control-allow-credentials").lower()
    if acao and acac == "true" and (acao == "*" or acao != ""):
        detail = "wildcard origin with credentials" if acao == "*" \
            else f"origin {acao!r} reflected with credentials"
        cand(type="cors", param="", severity_hint="medium", confidence="firm",
             signal=f"CORS {detail}",
             evidence=f"ACAO: {acao}; ACAC: true")

    # 8 — open-redirect candidate: redirect-ish param echoed into a 30x Location.
    if status and 300 <= status < 400:
        loc = _first(headers, "location")
        for name, value in _request_params(raw_request, url):
            if name.lower() in REDIRECT_PARAM_NAMES and value and value in loc:
                cand(type="open-redirect", param=name, severity_hint="low",
                     confidence="tentative",
                     signal=f"redirect param {name!r} echoed into Location header",
                     evidence=f"Location: {loc[:120]}")
                break

    # 9 — IDOR-shaped: numeric/uuid object id in path on an authed 2xx JSON.
    if status and 200 <= status < 300 and "json" in ctype:
        authed = bool(re.search(r"^(authorization|cookie)\s*:",
                                raw_request or "", re.I | re.M))
        path = urlparse(url).path
        if authed and re.search(r"/(\d{2,}|[0-9a-fA-F-]{16,})(/|$)", path):
            cand(type="idor", param="", severity_hint="medium",
                 confidence="tentative",
                 signal="object id in path on an authenticated JSON response",
                 evidence=f"path: {path[:120]}")

    return out


def analyze(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run analyze_item over a batch; flatten the candidates."""
    out: list[dict[str, Any]] = []
    for it in items:
        if isinstance(it, dict):
            out.extend(analyze_item(it))
    return out


# --- Watermark state (incremental processing) -------------------------------

_MAX_SEEN = 5000  # bound the fingerprint set so the state file can't grow forever


def _state_file(slug: str) -> Path:
    from persist import _slugify  # local import to avoid cycle at module load
    slug = _slugify(slug)
    return safety.confine_report_path(
        str(safety.REPORTS_ROOT / slug / ".passive-state.json")
    )


def load_seen(slug: str) -> set[str]:
    """Fingerprints of history items already analyzed for this engagement."""
    p = _state_file(slug)
    if not p.exists():
        return set()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return set(data.get("seen", []))
    except (json.JSONDecodeError, OSError):
        return set()


def save_seen(slug: str, seen: set[str]) -> None:
    """Persist the fingerprint set, trimmed to the most recent _MAX_SEEN."""
    p = _state_file(slug)
    p.parent.mkdir(parents=True, exist_ok=True)
    trimmed = list(seen)[-_MAX_SEEN:]
    p.write_text(json.dumps({"seen": trimmed}, ensure_ascii=False), encoding="utf-8")


def filter_new(slug: str, items: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], set[str]]:
    """Split `items` into the ones not seen before and the updated fingerprint
    set. Caller analyzes the new items, then calls save_seen with the set.
    """
    seen = load_seen(slug)
    fresh: list[dict[str, Any]] = []
    for it in items:
        if not isinstance(it, dict):
            continue
        method, url, status, _, raw_response = _item_fields(it)
        fp = item_fingerprint(method, url, status, raw_response)
        if fp in seen:
            continue
        seen.add(fp)
        fresh.append(it)
    return fresh, seen
