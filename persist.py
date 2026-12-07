"""Persistence layer — append-only JSONL request log + markdown finding writer
+ engagement state (engagement.yaml) read/advance helpers.

Disk is ground truth: Burp Community loses project state on close, so every
request worth remembering gets logged here. Reports live under REPORTS_ROOT
so the report reviewer can read without opening Burp.

All writes go through safety.confine_report_path and strip auth headers.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

import safety

STATE_FILENAME = "engagement.yaml"
TEMPLATE_PATH = Path(__file__).parent / "templates" / "engagement.yaml"

# Fallback copy of templates/engagement.yaml, embedded as a string so a
# non-editable `pip install` — which ships .py modules but not data files in
# this flat layout — can still create engagements. The on-disk template stays
# the source of truth; this is used ONLY when that file is absent. The two are
# kept in lockstep by tests/test_persist.py, which parses both and asserts they
# produce identical data, so they cannot silently drift.
_EMBEDDED_TEMPLATE = """\
# engagement.yaml — single source of truth for one pentest engagement.
# Lives at reports/<engagement>/engagement.yaml. Human-editable.
# Every phase skill reads it on start and writes back on checkpoint.

engagement: acme-webapp          # slug, matches reports/<slug>/ dir
client: ACME Corp
scope:
  hosts:
    - app.acme.test
    - api.acme.test
  notes: |
    Staging only. No prod. No DoS.
window:
  start: 2026-11-14
  end:   2026-11-21

# Identity header — unique, grep-able tag our traffic carries so the client's
# blue team can filter it out of SIEM / WAF alerts. Agreed in writing BEFORE
# the engagement starts. Injected on every outbound call by safety.py.
identity:
  header_name: X-Pentest-ID
  header_value: null             # e.g. Otoi/acme-webapp/2026-11-14
  agreed_with_client: null       # ISO date the client confirmed the whitelist

# ---------------------------------------------------------------------------
# Auth state — captured once, reused by later phases.
# ---------------------------------------------------------------------------
auth:
  status: pending                # pending | done | skipped | blocked
  method: null                   # session-cookie | bearer | basic | none
  captured_at: null              # ISO8601 UTC
  cookie_jar: null               # path under reports/<slug>/ if applicable
  notes: null

# ---------------------------------------------------------------------------
# Phases — status drives the resume logic. Order is the default execution
# order; a phase can be skipped if it does not apply.
# ---------------------------------------------------------------------------
phases:
  recon:
    status: pending              # pending | in_progress | done | skipped | blocked
    checkpoint: null             # ISO8601 UTC, written by advance_phase
    artifacts: []                # file paths under reports/<slug>/
    cursor: null                 # free-form: "42/210 urls", "last=/api/v1/orders"
    notes: null
  auth:                          # /pentest-auth — checks: rate_limit, user_enum, session, jwt, reset_mfa
    status: pending
    checkpoint: null
    artifacts: []
    cursor: null
    notes: null
  crawl:
    status: pending
    checkpoint: null
    artifacts: []
    cursor: null
    notes: null
  baseline_scan:
    status: pending
    checkpoint: null
    artifacts: []
    notes: null
  verify:
    status: pending
    checkpoint: null
    notes: null
  report:
    status: pending
    checkpoint: null
    artifacts: []
    notes: null

# ---------------------------------------------------------------------------
# Nuclei triage noise denylist — template-ids triage_nuclei drops on top of its
# built-in defaults. Teach it what's noise for THIS target once; re-runs honor
# it. Built-in defaults already cover tech-detect, TLS/ssl info, waf-detect,
# http-missing-security-headers (roundout owns headers), etc.
# ---------------------------------------------------------------------------
nuclei_noise: []
#  - custom-banner-template
#  - vendor-specific-info-check

# ---------------------------------------------------------------------------
# Verify queue — items surfaced by recon/crawl/baseline/passive/nuclei that
# need targeted follow-up (repeater, intruder, manual). Drained during the
# `verify` phase. The passive hook (passive_scan_history) and nuclei triage
# (triage_nuclei) both write here, de-duplicated by `dedupe_key` so one signal
# seen N times is ONE row with hits=N — never N rows.
# ---------------------------------------------------------------------------
verify_queue:
  # - id: vq-001
  #   type: sqli                 # sqli | xss | idor | ssrf | cors | <nuclei-template-id> | ...
  #   source: passive_hook       # passive_hook | nuclei | manual
  #   host: api.acme.test
  #   url: https://api.acme.test/v1/search?q='   # a sample sighting
  #   path_template: /v1/search  # per-object ids collapsed (/users/{id})
  #   param: q
  #   severity_hint: high
  #   confidence: firm           # tentative | firm | high
  #   signal: "SQL engine error string in response body"
  #   evidence: "...short redacted snippet..."
  #   detected_by: passive_hook
  #   status: pending            # pending | in_progress | confirmed | false_positive | skipped
  #   dedupe_key: "passive_hook:sqli:api.acme.test:/v1/search:q"
  #   hits: 3                     # times this signal was seen
  #   first_seen: 2026-11-14T...  # ISO8601 UTC
  #   last_seen: 2026-11-14T...
  #   samples: []                 # up to 5 distinct sighting URLs
  #   auto_confirmed: true        # (nuclei only) OOB/high-signal hit
  #   finding: null               # filename once a finding is written

# ---------------------------------------------------------------------------
# Findings written — mirrors files on disk; keeps a flat index for resume.
# ---------------------------------------------------------------------------
findings_written: []
#  - 2026-11-14-high-sqli-search.md
"""


def _load_template() -> str:
    """Return the engagement-template text: the on-disk file when present
    (editable install, Claude Code plugin, repo checkout), otherwise the
    embedded fallback (non-editable pip install, where data files aren't shipped)."""
    if TEMPLATE_PATH.exists():
        return TEMPLATE_PATH.read_text(encoding="utf-8")
    return _EMBEDDED_TEMPLATE


PHASE_STATUSES = {"pending", "in_progress", "done", "skipped", "blocked"}
DEFAULT_PHASES = ["recon", "auth", "crawl", "baseline_scan", "verify", "report"]

AUTH_HEADER_RE = re.compile(
    r"^(authorization|cookie|set-cookie|x-api-key|x-auth-token|proxy-authorization)\s*:",
    re.I | re.M,
)

SLUG_RE = re.compile(r"[^a-z0-9-]+")

# Request-line + Host-header parser for raw HTTP/1.1 captured from Burp.
# Group 1: method, 2: path, 3: host, 4: port (optional).
REQUEST_LINE_RE = re.compile(r"^([A-Z]+)\s+(\S+)\s+HTTP/", re.M)
HOST_HEADER_RE = re.compile(r"^Host:\s*([^\r\n:]+)(?::(\d+))?", re.I | re.M)

# Burp MCP truncates serialized items at 5000 chars and appends this marker.
UPSTREAM_TRUNC_MARKER = "... (truncated)"

# Ports we treat as HTTPS when scheme must be inferred (raw HTTP/1.1 drops it).
HTTPS_PORTS = {443, 8443, 9443}


def _today_log() -> Path:
    name = f"{datetime.now(timezone.utc).strftime('%Y-%m-%d')}-requests.jsonl"
    return safety.confine_report_path(str(safety.REPORTS_ROOT / name))


def _strip_auth(text: str) -> str:
    return AUTH_HEADER_RE.sub(r"\1: [REDACTED]", text)


def _cap(text: str, limit: int = safety.RESPONSE_CAP_BYTES) -> str:
    b = text.encode("utf-8", errors="replace")
    if len(b) <= limit:
        return text
    return b[:limit].decode("utf-8", errors="replace") + "\n...[truncated]"


def log_request(
    method: str,
    url: str,
    status: int,
    request_bytes: str = "",
    response_bytes: str = "",
) -> str:
    """Append one request/response pair to today's JSONL log. Scope-checked."""
    try:
        safety.check_in_scope(url)
    except safety.SafetyBlock as e:
        return f"BLOCKED: {e}"

    path = _today_log()
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "method": method.upper(),
        "url": url,
        "status": status,
        "request": _cap(_strip_auth(request_bytes)),
        "response": _cap(_strip_auth(response_bytes)),
    }
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return f"logged -> {path}"


def _slugify(s: str) -> str:
    return SLUG_RE.sub("-", s.lower()).strip("-")[:60] or "finding"


def save_finding(slug: str, severity: str, title: str, body: str) -> str:
    """Write a markdown finding under REPORTS_ROOT."""
    sev = severity.lower().strip()
    if sev not in {"info", "low", "medium", "high", "critical"}:
        return f"BLOCKED: bad severity {severity!r}"
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    name = f"{date}-{sev}-{_slugify(slug)}.md"
    try:
        path = safety.confine_report_path(str(safety.REPORTS_ROOT / name))
    except safety.SafetyBlock as e:
        return f"BLOCKED: {e}"

    path.parent.mkdir(parents=True, exist_ok=True)
    md = (
        f"# {title}\n\n"
        f"- **Severity:** {sev}\n"
        f"- **Date (UTC):** {date}\n\n"
        f"## Details\n\n{body}\n"
    )
    path.write_text(md, encoding="utf-8")
    return f"wrote -> {path}"


# ---------------------------------------------------------------------------
# Engagement state — engagement.yaml is the single source of truth for where
# an engagement is. Phase skills read it on start, write back on checkpoint.
# ---------------------------------------------------------------------------


def _state_path(engagement: str) -> Path:
    slug = _slugify(engagement)
    return safety.confine_report_path(
        str(safety.REPORTS_ROOT / slug / STATE_FILENAME)
    )


def read_state(engagement: str) -> dict[str, Any]:
    """Load engagement.yaml for <engagement>. Raises FileNotFoundError if absent."""
    path = _state_path(engagement)
    if not path.exists():
        raise FileNotFoundError(f"no engagement state at {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data or {}


def advance_phase(engagement: str, phase: str, patch: dict[str, Any]) -> str:
    """Merge patch into state['phases'][phase], stamp checkpoint, write back.

    `patch` may set status, cursor, artifacts, notes, etc. Status (if present)
    is validated against PHASE_STATUSES. The checkpoint timestamp is always
    overwritten with 'now'.
    """
    if "status" in patch and patch["status"] not in PHASE_STATUSES:
        return f"BLOCKED: bad status {patch['status']!r}"

    state = read_state(engagement)
    phases = state.setdefault("phases", {})
    entry = phases.setdefault(phase, {})
    entry.update(patch)
    entry["checkpoint"] = datetime.now(timezone.utc).isoformat()

    path = _state_path(engagement)
    path.write_text(
        yaml.safe_dump(state, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return f"advanced {phase} -> {entry.get('status', '?')} @ {entry['checkpoint']}"


def list_engagements() -> list[dict[str, Any]]:
    """List every engagement under REPORTS_ROOT with a state file. Cheap read."""
    out: list[dict[str, Any]] = []
    if not safety.REPORTS_ROOT.exists():
        return out
    for child in sorted(safety.REPORTS_ROOT.iterdir()):
        if not child.is_dir():
            continue
        state_file = child / STATE_FILENAME
        if not state_file.exists():
            continue
        try:
            data = yaml.safe_load(state_file.read_text(encoding="utf-8")) or {}
        except Exception as e:
            out.append({"engagement": child.name, "error": str(e)})
            continue
        phases = data.get("phases") or {}
        out.append(
            {
                "engagement": data.get("engagement") or child.name,
                "client": data.get("client"),
                "window": data.get("window"),
                "phase_status": {k: (v or {}).get("status") for k, v in phases.items()},
            }
        )
    return out


def start_engagement(
    slug: str,
    client: str,
    hosts: list[str],
    window_start: str | None = None,
    window_end: str | None = None,
) -> str:
    """Create reports/<slug>/engagement.yaml from the template with identity
    + scope + window prefilled. Refuses to overwrite an existing state file.
    """
    slug = _slugify(slug)
    if not slug:
        return "BLOCKED: empty slug"
    if not hosts:
        return "BLOCKED: at least one scope host required"

    path = _state_path(slug)
    if path.exists():
        return f"BLOCKED: engagement.yaml already exists at {path}"

    data = yaml.safe_load(_load_template()) or {}
    data["engagement"] = slug
    data["client"] = client
    data["scope"] = {"hosts": list(hosts), "notes": (data.get("scope") or {}).get("notes")}
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    data["window"] = {
        "start": window_start or today,
        "end": window_end,
    }

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return f"started -> {path}"


# ---------------------------------------------------------------------------
# Replay layer — snapshot Burp proxy history to disk before the Burp process
# dies, then re-fire selected requests through send_http1_request on resume.
#
# Why: Burp Community has no project-save. When Burp exits, proxy history is
# gone. Our JSONL only has traffic Claude explicitly logged, so browser-driven
# exploration is lost too. This layer pulls history straight from Burp's MCP
# (GetProxyHttpHistoryRegex, verified 2026-11-18 against PortSwigger/mcp-server
# source) and persists full raw bytes per item — up to the upstream's 5000-char
# per-item cap, flagged where hit.
# ---------------------------------------------------------------------------


def replay_log_path(slug: str, date: str | None = None) -> Path:
    """reports/<slug>/replay-YYYY-MM-DD.jsonl"""
    slug = _slugify(slug)
    date = date or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return safety.confine_report_path(
        str(safety.REPORTS_ROOT / slug / f"replay-{date}.jsonl")
    )


def parse_raw_request(raw: str) -> dict[str, Any]:
    """Pull method, path, host, port out of a raw HTTP/1.1 request string.

    Returns {} if the request line or Host header can't be parsed. Scheme is
    not recoverable from the raw request alone (Burp's MCP serialization drops
    HttpService) — caller infers from port (443→https, else http) and may be
    wrong for non-standard https ports. Document this to the user.
    """
    rl = REQUEST_LINE_RE.search(raw)
    if not rl:
        return {}
    method, path = rl.group(1), rl.group(2)
    host_m = HOST_HEADER_RE.search(raw)
    if not host_m:
        return {}
    host = host_m.group(1).strip()
    port = int(host_m.group(2)) if host_m.group(2) else 443
    return {"method": method, "path": path, "host": host, "port": port}


def _was_upstream_truncated(text: str) -> bool:
    return isinstance(text, str) and text.endswith(UPSTREAM_TRUNC_MARKER)


def find_in_request_log(
    method: str, host: str, path: str, days: int = 7
) -> dict[str, Any] | None:
    """Scan recent log_request JSONL files for a matching entry.

    Preferred rehydration source when upstream proxy history truncates an item
    at 5000 chars: our own log holds the full bytes (up to RESPONSE_CAP_BYTES,
    8 KB default) and the full URL with scheme. Match is method + host + path
    (ignoring query). Returns the most recent hit, or None.
    """
    from datetime import timedelta

    today = datetime.now(timezone.utc).date()
    want_path = path.split("?", 1)[0]
    want_method = method.upper()
    for i in range(days):
        day = today - timedelta(days=i)
        fname = f"{day.isoformat()}-requests.jsonl"
        p = safety.REPORTS_ROOT / fname
        if not p.exists():
            continue
        hit: dict[str, Any] | None = None
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if e.get("method") != want_method:
                continue
            url = e.get("url", "")
            if host not in url:
                continue
            # crude path check — url contains host+path prefix
            if want_path not in url.split("?", 1)[0]:
                continue
            hit = e  # keep scanning; last match in file wins (most recent)
        if hit:
            return hit
    return None


def write_replay_entry(
    slug: str,
    raw_request: str,
    raw_response: str,
    notes: str | None = None,
    date: str | None = None,
) -> dict[str, Any]:
    """Scrub + scope-check + append one history item to replay JSONL.

    Returns a result dict: {status: "ok"|"out_of_scope"|"unparseable",
    host?, truncated_req?, truncated_resp?}. Does not raise on skip — the
    caller is iterating a batch and needs per-item status.
    """
    parsed = parse_raw_request(raw_request or "")
    if not parsed:
        return {"status": "unparseable"}

    # Scope check — host must be in SCOPE_HOSTS or we drop silently.
    if parsed["host"] not in safety.SCOPE_HOSTS:
        return {"status": "out_of_scope", "host": parsed["host"]}

    truncated_req = _was_upstream_truncated(raw_request)
    truncated_resp = _was_upstream_truncated(raw_response)

    # If upstream truncated either side, try to rehydrate from our own
    # log_request JSONL (full bytes + full URL with scheme).
    rehydrated_fields: list[str] = []
    scheme_source = "port_heuristic"
    scheme_https = parsed["port"] in HTTPS_PORTS
    scrubbed_req = _strip_auth(raw_request or "")
    scrubbed_resp = _strip_auth(raw_response or "")
    if truncated_req or truncated_resp:
        hit = find_in_request_log(parsed["method"], parsed["host"], parsed["path"])
        if hit:
            if truncated_req and hit.get("request"):
                scrubbed_req = _strip_auth(hit["request"])  # already scrubbed at log time, cheap re-pass
                rehydrated_fields.append("request")
                truncated_req = False
            if truncated_resp and hit.get("response"):
                scrubbed_resp = _strip_auth(hit["response"])
                rehydrated_fields.append("response")
                truncated_resp = False
            url = hit.get("url", "")
            if url.startswith("https://"):
                scheme_https = True
                scheme_source = "log_url"
            elif url.startswith("http://"):
                scheme_https = False
                scheme_source = "log_url"

    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "method": parsed["method"],
        "host": parsed["host"],
        "port": parsed["port"],
        "https": scheme_https,
        "scheme_source": scheme_source,  # log_url | port_heuristic
        "path": parsed["path"],
        "request": scrubbed_req,
        "response": scrubbed_resp,
        "notes": notes or "",
        "upstream_truncated": truncated_req or truncated_resp,
        "rehydrated_from_log": rehydrated_fields,
    }

    path = replay_log_path(slug, date)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    return {
        "status": "ok",
        "host": parsed["host"],
        "truncated_req": truncated_req,
        "truncated_resp": truncated_resp,
        "rehydrated_from_log": rehydrated_fields,
        "scheme_source": scheme_source,
    }


def read_replay_entries(path: Path) -> list[dict[str, Any]]:
    """Load a replay JSONL. Returns [] if missing. Malformed lines skipped."""
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def inject_auth(raw_request: str, auth_headers: dict[str, str]) -> str:
    """Rewrite named headers in a raw HTTP/1.1 request. Case-insensitive match,
    append if absent. Used at replay time to splice fresh session material into
    a request whose original auth was scrubbed at checkpoint time.
    """
    if not auth_headers:
        return raw_request

    # Split headers from body on the first blank line.
    head, sep, body = raw_request.partition("\r\n\r\n")
    if not sep:
        head, sep, body = raw_request.partition("\n\n")
        if not sep:
            return raw_request  # malformed; let upstream deal with it

    lines = head.split("\r\n") if "\r\n" in head else head.split("\n")
    lower_names = {k.lower(): (k, v) for k, v in auth_headers.items()}
    kept: list[str] = []
    seen: set[str] = set()
    for i, line in enumerate(lines):
        if i == 0:  # request line stays
            kept.append(line)
            continue
        name = line.split(":", 1)[0].strip().lower() if ":" in line else ""
        if name in lower_names:
            orig_name, val = lower_names[name]
            kept.append(f"{orig_name}: {val}")
            seen.add(name)
        else:
            kept.append(line)
    for name, (orig_name, val) in lower_names.items():
        if name not in seen:
            kept.append(f"{orig_name}: {val}")

    return "\r\n".join(kept) + "\r\n\r\n" + body


def next_phase(engagement: str) -> str | None:
    """Return the first phase whose status is 'pending' or 'in_progress', in
    DEFAULT_PHASES order. None if all done/skipped/blocked.
    """
    state = read_state(engagement)
    phases = state.get("phases") or {}
    for name in DEFAULT_PHASES:
        entry = phases.get(name) or {}
        if entry.get("status") in {"pending", "in_progress", None}:
            return name
    return None


# ---------------------------------------------------------------------------
# Verify-queue merge — the shared sink for both the passive hook (passive.py)
# and the Nuclei triage layer (triage.py). Both produce "candidate" dicts; this
# layer de-duplicates them into engagement.yaml's verify_queue so the same
# signal seen a hundred times is ONE queue item with a hit counter, not a
# hundred rows. This is the thing Burp Pro's passive scanner does NOT do —
# it re-raises the same issue per request and never collapses across re-scans.
#
# Candidate shape (both sources emit this):
#   {type, source, host, url, path_template?, param, severity_hint,
#    confidence, signal, evidence, status?, auto_confirmed?}
# ---------------------------------------------------------------------------

VERIFY_STATUSES = {"pending", "in_progress", "confirmed", "false_positive", "skipped"}
# Statuses a human owns — merge never overwrites these on an existing item.
HUMAN_OWNED_STATUSES = {"in_progress", "confirmed", "false_positive", "skipped"}
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONF_RANK = {"tentative": 0, "firm": 1, "high": 2}

_VQ_ID_RE = re.compile(r"vq-(\d+)")
# Path-segment normalizers so /users/42 and /users/99 collapse to /users/{id}.
_NUM_SEG_RE = re.compile(r"^\d+$")
_HEX_SEG_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_UUID_SEG_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def path_template(url_or_path: str) -> str:
    """Collapse a URL or path to a template: strip scheme/host/query, then
    replace numeric / uuid / long-hex path segments with placeholders so
    per-object URLs dedupe to one key. '/api/users/42?x=1' -> '/api/users/{id}'.
    """
    if not url_or_path:
        return "/"
    s = url_or_path
    if "://" in s:
        s = s.split("://", 1)[1]
        s = "/" + s.split("/", 1)[1] if "/" in s else "/"
    s = s.split("?", 1)[0].split("#", 1)[0]
    if not s.startswith("/"):
        s = "/" + s
    out: list[str] = []
    for seg in s.split("/"):
        if _UUID_SEG_RE.match(seg):
            out.append("{uuid}")
        elif _NUM_SEG_RE.match(seg):
            out.append("{id}")
        elif _HEX_SEG_RE.match(seg):
            out.append("{hex}")
        else:
            out.append(seg)
    tmpl = "/".join(out)
    return tmpl or "/"


def dedupe_key(source: str, type_: str, host: str, ptmpl: str, param: str) -> str:
    """Stable identity of a verify-queue item. Same key => same row, hit++."""
    return f"{source}:{type_}:{host}:{ptmpl}:{param}"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def merge_verify_queue(
    engagement: str,
    candidates: list[dict[str, Any]],
    in_scope_hosts: set[str] | None = None,
    max_samples: int = 5,
) -> dict[str, Any]:
    """De-dupe `candidates` into state.verify_queue and write engagement.yaml back.

    New key          -> append a row (vq-NNN), hits=1.
    Existing key     -> hits++, last_seen=now, upgrade severity/confidence if the
                        new sighting is stronger, add a sample URL (capped),
                        but NEVER overwrite a human-owned status.
    Out-of-scope host -> dropped (defense in depth; scanners should be scoped
                        already, but untrusted output is filtered here too).

    Returns a summary dict with new/updated/skipped counts.
    """
    scope = in_scope_hosts if in_scope_hosts is not None else safety.SCOPE_HOSTS
    state = read_state(engagement)
    queue = state.get("verify_queue")
    if not isinstance(queue, list):
        queue = []

    by_key: dict[str, dict[str, Any]] = {}
    max_id = 0
    for item in queue:
        if not isinstance(item, dict):
            continue
        k = item.get("dedupe_key")
        if k:
            by_key[k] = item
        m = _VQ_ID_RE.search(str(item.get("id", "")))
        if m:
            max_id = max(max_id, int(m.group(1)))

    new = updated = skipped_oos = 0
    now = _now()
    for c in candidates:
        host = (c.get("host") or "").strip()
        if host and scope and host not in scope:
            skipped_oos += 1
            continue
        ptmpl = c.get("path_template") or path_template(c.get("url", ""))
        param = c.get("param", "") or ""
        key = dedupe_key(c["source"], c["type"], host, ptmpl, param)
        existing = by_key.get(key)
        if existing is not None:
            existing["hits"] = int(existing.get("hits", 1)) + 1
            existing["last_seen"] = now
            if SEV_RANK.get(c.get("severity_hint", ""), -1) > SEV_RANK.get(
                existing.get("severity_hint", ""), -1
            ):
                existing["severity_hint"] = c["severity_hint"]
            if CONF_RANK.get(c.get("confidence", ""), -1) > CONF_RANK.get(
                existing.get("confidence", ""), -1
            ):
                existing["confidence"] = c["confidence"]
            samples = existing.setdefault("samples", [])
            url = c.get("url")
            if url and url not in samples and len(samples) < max_samples:
                samples.append(url)
            updated += 1
        else:
            max_id += 1
            status = c.get("status", "pending")
            if status not in VERIFY_STATUSES:
                status = "pending"
            row: dict[str, Any] = {
                "id": f"vq-{max_id:03d}",
                "type": c["type"],
                "source": c["source"],
                "host": host,
                "url": c.get("url"),
                "path_template": ptmpl,
                "param": param,
                "severity_hint": c.get("severity_hint", "info"),
                "confidence": c.get("confidence", "tentative"),
                "signal": c.get("signal", ""),
                "evidence": c.get("evidence", ""),
                "detected_by": c["source"],
                "status": status,
                "dedupe_key": key,
                "hits": 1,
                "first_seen": now,
                "last_seen": now,
                "samples": [c["url"]] if c.get("url") else [],
                "finding": None,
            }
            if c.get("auto_confirmed"):
                row["auto_confirmed"] = True
            queue.append(row)
            by_key[key] = row
            new += 1

    state["verify_queue"] = queue
    path = _state_path(engagement)
    path.write_text(
        yaml.safe_dump(state, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return {
        "new": new,
        "updated": updated,
        "skipped_out_of_scope": skipped_oos,
        "queue_size": len(queue),
    }


def read_verify_queue(
    engagement: str, status: str = "", source: str = ""
) -> list[dict[str, Any]]:
    """Return verify_queue rows, optionally filtered by status and/or source."""
    state = read_state(engagement)
    queue = state.get("verify_queue")
    if not isinstance(queue, list):
        return []
    out = [x for x in queue if isinstance(x, dict)]
    if status:
        out = [x for x in out if x.get("status") == status]
    if source:
        out = [x for x in out if x.get("source") == source]
    return out
