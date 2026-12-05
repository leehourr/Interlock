"""Nuclei triage — false-positive + noise filter over `nuclei -jsonl` output.

WHAT IT IS (high level): the layer between Nuclei's raw result stream and the
verify_queue. Nuclei emits one JSON line per template match. On a real target
most of those lines are noise (tech-detect, TLS info, fingerprinting) or the
SAME template firing on fifty URLs. This reads the file, throws out the known
noise, collapses duplicates, and splits what's left into two buckets:

    confirmed    — high-signal: an out-of-band interaction fired (interactsh
                   canary hit), or a high/critical template with extracted
                   evidence. These still get a human-written finding, but the
                   triage says "look here first."
    needs_verify — everything else worth a look (medium+ that isn't noise).

HOW IT BEATS BURP PRO'S ISSUE TREE:
  1. Cross-scan dedupe. Pro de-dupes within one scan; re-scan and the issues
     pile up again. We dedupe by (template-id, host) and merge into the same
     verify_queue row across every run, with a hit counter + sample URLs.
  2. Tunable noise denylist. Pro's confidence is fixed. Ours is a built-in
     default denylist PLUS a per-engagement `nuclei_noise:` list in
     engagement.yaml — you teach it what's noise for THIS target once.
  3. OOB-aware confidence. An `oob`-tagged template firing (interactsh canary
     confirmation) is auto-routed to `confirmed` — Pro treats Collaborator hits
     as just another issue in the flat list.

Pure/analytic: triage() takes parsed JSONL rows and returns candidate dicts
(persist.merge_verify_queue shape) plus a stats dict. The MCP tool in server.py
reads the file, applies engagement scope + noise overrides, and merges.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# Built-in noise — template-ids whose hits are almost always informational on a
# web-app engagement, or covered by another phase (headers => /pentest-roundout).
NOISE_TEMPLATE_IDS: set[str] = {
    "tech-detect",
    "wappalyzer-tech-detect",
    "favicon-detection",
    "waf-detect",
    "metatag-cms",
    "http-missing-security-headers",   # roundout owns headers
    "options-method",
    "tls-version",
    "ssl-issuer",
    "ssl-dns-names",
    "deprecated-tls",
    "robots-txt-endpoint",
    "sitemap-detect",
    "dns-waf-detect",
    "cname-fingerprint",
    "caa-fingerprint",
    "mysql-native-password",
    "openapi",
    "swagger-api",
}
# Noise tags — a hit is noise if ALL its tags fall in here (fingerprint-only).
NOISE_TAGS: set[str] = {"tech", "fingerprint", "waf", "detect", "dns"}

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def parse_jsonl(text: str) -> list[dict[str, Any]]:
    """Parse nuclei -jsonl output. One JSON object per line; bad lines skipped.
    Tolerates a top-level JSON array too (some nuclei versions / wrappers)."""
    rows: list[dict[str, Any]] = []
    stripped = text.lstrip()
    if stripped.startswith("["):
        try:
            arr = json.loads(stripped)
            return [x for x in arr if isinstance(x, dict)]
        except json.JSONDecodeError:
            pass
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def _row_fields(row: dict[str, Any]) -> dict[str, Any]:
    """Normalize the nuclei fields we use, tolerant of schema drift."""
    info = row.get("info") or {}
    tags = info.get("tags")
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    elif not isinstance(tags, list):
        tags = []
    matched = (
        row.get("matched-at")
        or row.get("matched_at")
        or row.get("host")
        or row.get("url")
        or ""
    )
    host = urlparse(matched).hostname or (
        matched.split(":", 1)[0] if matched and "://" not in matched else ""
    )
    extracted = row.get("extracted-results") or row.get("extracted_results") or []
    # OOB (interactsh) confirmation: the official JSONL schema has NO dedicated
    # `interaction` field (verified 2026-12-03 against docs.projectdiscovery.io
    # — see research/sources.md). The reliable signal is the template's `oob`
    # tag plus the template firing at all. `interaction`/`interactsh_protocol`
    # are read only as tolerant extras some wrappers inject; never relied on.
    interaction = (
        row.get("interaction")
        or row.get("interactsh_protocol")
        or row.get("oob")
    )
    return {
        "template_id": row.get("template-id") or row.get("templateID") or row.get("template_id") or "",
        "name": info.get("name") or "",
        "severity": (info.get("severity") or "unknown").lower(),
        "tags": [str(t).lower() for t in tags],
        "matched_at": matched,
        "host": host or "",
        "matcher_name": row.get("matcher-name") or row.get("matcher_name") or "",
        "matcher_status": row.get("matcher-status", row.get("matcher_status", True)),
        "extracted": extracted if isinstance(extracted, list) else [extracted],
        "interaction": interaction,
    }


def _is_noise(f: dict[str, Any], noise_ids: set[str]) -> bool:
    if f["template_id"] in noise_ids:
        return True
    tags = f["tags"]
    if tags and all(t in NOISE_TAGS for t in tags):
        return True
    return False


def _confidence_and_status(f: dict[str, Any]) -> tuple[str, str, bool]:
    """Route one normalized hit. Returns (confidence, status, auto_confirmed).

    confirmed  => OOB interaction fired, OR high/critical with extracted evidence.
    needs verify => everything else kept.
    """
    sev = f["severity"]
    if f["interaction"] or "oob" in f["tags"]:
        return "high", "confirmed", True
    if sev in ("high", "critical") and f["extracted"]:
        return "high", "confirmed", True
    if sev in ("high", "critical"):
        return "firm", "pending", False
    if sev == "medium":
        return "firm", "pending", False
    return "tentative", "pending", False


def triage(
    rows: list[dict[str, Any]],
    noise_ids: set[str] | None = None,
    keep_info: bool = False,
    in_scope_hosts: set[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Filter + dedupe + route parsed nuclei rows.

    Returns (candidates, stats). Candidates are grouped by (template-id, host):
    one candidate per group, carrying a sample matched-at URL and evidence.
    """
    ids = (noise_ids or set()) | NOISE_TEMPLATE_IDS
    stats = {
        "parsed": len(rows),
        "dropped_matcher_false": 0,
        "dropped_noise": 0,
        "dropped_info": 0,
        "dropped_out_of_scope": 0,
        "groups": 0,
        "confirmed": 0,
        "needs_verify": 0,
    }
    # group key -> aggregate
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        f = _row_fields(row)
        if f["matcher_status"] is False:
            stats["dropped_matcher_false"] += 1
            continue
        if _is_noise(f, ids):
            stats["dropped_noise"] += 1
            continue
        if f["severity"] in ("info", "unknown") and not keep_info:
            stats["dropped_info"] += 1
            continue
        if in_scope_hosts is not None and f["host"] and f["host"] not in in_scope_hosts:
            stats["dropped_out_of_scope"] += 1
            continue

        key = (f["template_id"], f["host"])
        conf, status, auto = _confidence_and_status(f)
        g = groups.get(key)
        if g is None:
            evidence = ""
            if f["extracted"]:
                evidence = "extracted: " + ", ".join(str(x) for x in f["extracted"][:3])[:160]
            elif f["interaction"]:
                evidence = f"OOB interaction: {f['interaction']}"
            groups[key] = {
                "type": f["template_id"] or "nuclei-finding",
                "source": "nuclei",
                "host": f["host"],
                "url": f["matched_at"],
                "param": "",
                "severity_hint": f["severity"],
                "confidence": conf,
                "signal": f["name"] or f["template_id"],
                "evidence": evidence,
                "status": status,
                "auto_confirmed": auto,
                "_sev": SEV_ORDER.get(f["severity"], 0),
            }
        else:
            # Strengthen the group if this hit is stronger.
            if SEV_ORDER.get(f["severity"], 0) > g["_sev"]:
                g["_sev"] = SEV_ORDER.get(f["severity"], 0)
                g["severity_hint"] = f["severity"]
            if auto and not g["auto_confirmed"]:
                g["auto_confirmed"] = True
                g["status"] = "confirmed"
                g["confidence"] = "high"

    candidates: list[dict[str, Any]] = []
    for g in groups.values():
        g.pop("_sev", None)
        candidates.append(g)
        if g["status"] == "confirmed":
            stats["confirmed"] += 1
        else:
            stats["needs_verify"] += 1
    stats["groups"] = len(candidates)
    return candidates, stats


def triage_file(
    path: str | Path,
    noise_ids: set[str] | None = None,
    keep_info: bool = False,
    in_scope_hosts: set[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Read a nuclei -jsonl file and triage it. Raises FileNotFoundError if
    the file is absent. The file is UNTRUSTED input (attacker-influenced URLs
    and response snippets) — callers spotlight/parse, never exec."""
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    rows = parse_jsonl(text)
    return triage(rows, noise_ids=noise_ids, keep_info=keep_info,
                  in_scope_hosts=in_scope_hosts)
