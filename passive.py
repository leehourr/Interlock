"""Passive hook — read-only signal analyzer over Burp proxy history.

WHAT IT IS (high level): a passive scanner. It fires NO new traffic. It reads
request/response pairs Burp already captured while you browsed, looks for
trouble signs in them (reflected input, SQL errors, leaked secrets across ~26
provider token formats plus an entropy-gated generic catch, weak cookies,
missing headers, CORS holes, open-redirect params, IDOR-shaped URLs, internal-IP
and cloud-bucket disclosure), and drops each distinct signal into the
engagement's verify_queue for targeted follow-up in the `verify` phase.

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
import math
import re
from collections import Counter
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
# Each entry is a prefixed / structurally-anchored token so false positives stay
# near zero (unlike a bare "40 base64 chars" rule). anthropic MUST precede openai
# so an "sk-ant-" key is labelled correctly and the openai rule then skips it.
SECRET_RES = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_mws_key", re.compile(r"\bamzn\.mws\.[0-9a-f-]{36}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("google_oauth_token", re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("github_pat", re.compile(r"\bghp_[0-9A-Za-z]{36}\b")),
    ("github_oauth", re.compile(r"\bgho_[0-9A-Za-z]{36}\b")),
    ("github_app_token", re.compile(r"\b(?:ghu|ghs)_[0-9A-Za-z]{36}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{22,}\b")),
    ("gitlab_pat", re.compile(r"\bglpat-[0-9A-Za-z_\-]{20}\b")),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b")),
    ("stripe_test_key", re.compile(r"\b(?:sk|rk)_test_[0-9A-Za-z]{24,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[0-9A-Za-z_\-]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+")),
    ("sendgrid_key", re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b")),
    ("mailgun_key", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("twilio_account_sid", re.compile(r"\bAC[0-9a-fA-F]{32}\b")),
    ("twilio_api_key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("npm_token", re.compile(r"\bnpm_[0-9A-Za-z]{36}\b")),
    ("pypi_token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[0-9A-Za-z_\-]{50,}")),
    ("shopify_token", re.compile(r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b")),
    ("square_token", re.compile(r"\b(?:sq0atp|sq0csp)-[0-9A-Za-z_\-]{22,}\b")),
    ("digitalocean_token", re.compile(r"\bdop_v1_[0-9a-f]{64}\b")),
    ("azure_storage_key", re.compile(r"AccountKey=[0-9A-Za-z+/=]{66,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
]

# Generic fallback: a secret-ish keyword, then an assignment, then a long value.
# Alone this is noisy, so a hit is only reported when the captured value clears a
# Shannon-entropy floor (random key, not an English sentence or a short id) and
# wasn't already caught by a prefixed rule above. This is the "entropy de-noise"
# that keeps a broad net from drowning the queue in false positives.
GENERIC_SECRET_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|token|passwd|password|client[_-]?secret|access[_-]?key)"
    r"[\"'\s]{0,4}[:=][\"'\s]{0,4}([A-Za-z0-9+/_\-]{20,120})"
)
GENERIC_SECRET_ENTROPY_MIN = 3.5  # bits/char; random base64 ~5.5, English prose ~4

# Intel disclosure (not secrets, but leak internal topology / SSRF targets).
INTERNAL_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3})\b"  # 169.254 = cloud metadata link-local
)
CLOUD_BUCKET_RE = re.compile(
    r"\b(?:[a-z0-9.\-]+\.s3[.\-][a-z0-9\-]*\.?amazonaws\.com"
    r"|s3://[a-z0-9.\-]{3,}"
    r"|storage\.googleapis\.com/[a-z0-9._\-]+"
    r"|[a-z0-9.\-]+\.storage\.googleapis\.com"
    r"|[a-z0-9]+\.blob\.core\.windows\.net)\b",
    re.I,
)


def _shannon_entropy(s: str) -> float:
    """Bits per character. A random key scores high (~5+), an English word or a
    short numeric id scores low — the floor that de-noises GENERIC_SECRET_RE."""
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())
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

    # 3 — secrets in the body (redacted before storing). Report each DISTINCT
    # provider once (a body can leak an AWS key and a Stripe key — merge dedup
    # keys on the signal, so distinct types become distinct rows).
    matched_secrets: list[str] = []
    for label, rx in SECRET_RES:
        sm = rx.search(body)
        if sm:
            matched_secrets.append(sm.group(0))
            cand(type="secret-exposure", param="", severity_hint="high",
                 confidence="firm",
                 signal=f"{label} pattern in response body",
                 evidence=f"{label}: {_redact(sm.group(0))}")
    # 3b — generic keyword+value fallback, entropy-gated, skipping any value a
    # prefixed rule already caught. One hit per item is enough to flag it.
    for gm in GENERIC_SECRET_RE.finditer(body):
        val = gm.group(1)
        if any(val in s or s in val for s in matched_secrets):
            continue
        if _shannon_entropy(val) < GENERIC_SECRET_ENTROPY_MIN:
            continue
        cand(type="secret-exposure", param="", severity_hint="high",
             confidence="tentative",
             signal="high-entropy secret-like value in a credential keyword context",
             evidence=f"generic: {_redact(val)}")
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

    # 10 — internal/private IP leaked in the body: topology disclosure + SSRF
    # target hints (169.254.169.254 = cloud metadata).
    m = INTERNAL_IP_RE.search(body)
    if m:
        cand(type="intel-disclosure", param="", severity_hint="low",
             confidence="tentative",
             signal="internal/private IP address in response body",
             evidence=_snippet(body, m.start()))

    # 11 — cloud storage bucket URL in the body: worth checking for public listing
    # / misconfigured ACLs out of band.
    m = CLOUD_BUCKET_RE.search(body)
    if m:
        cand(type="intel-disclosure", param="", severity_hint="info",
             confidence="tentative",
             signal="cloud storage bucket URL in response body",
             evidence=_snippet(body, m.start()))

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
