"""diff_fuzz — adaptive differential response analysis.

A general behaviour-analysis engine: send a baseline, send each probe, diff the
response signatures, and confirm the interesting ones with a control partner.
Two uses, one engine:

  1. **Novel-injection discovery** (default probe set) — our Community-Edition
     stand-in for Burp Pro's Backslash-Powered Scanner. The BPS source is
     Apache-2.0 but hooks `IScannerCheck`, which is Pro-gated, so the
     open-source extension cannot run inside Community. The built-in PROBES
     re-implement its core idea: metacharacter probe vs escaped twin, where a
     twin that reverts to baseline proves the raw char was parsed as code.

  2. **Behaviour analysis** (`--probes-file`) — the same differential machinery
     over caller-supplied value pairs instead of injection metachars. Feed it a
     JSON array of `[name, probe, partner, pair_type]` with pair_type `literal`
     (bare value, no sentinel wrap) to ask a broader question: does swapping one
     input dimension (an object id, a role token, a price, a boundary value)
     change the response shape while a control twin does not? That asymmetry is
     a logic / access / design oracle, not only an injection one. This is the
     named `behavior_analysis` sub-skill's engine — Burp AT ships a
     behaviour-analysis skill; this is its free-stack counterpart, with the
     agent loop doing the adaptive reasoning on top.

What survives is a candidate surface for `/pentest-inject` (injection) or
`/pentest-roundout` (behaviour) to verify by hand or under HITL.

Invocation (from /pentest-inject via Bash, same pattern as Katana/Nuclei):

    python tools/diff_fuzz.py \\
        --url 'https://target/api/search?q=FUZZ' \\
        --method GET \\
        --baseline 3 \\
        --rl 10 \\
        --out "$SCRATCH/diff-fuzz-<slug>.jsonl"

FUZZ marks the injection point (query string, body, header value — anywhere the
probe should be substituted). Scope is enforced via the project's safety.py.

Output is JSONL: one object per probe, with `signature`, `delta_from_baseline`,
`confirmed_by_partner`, and the full request/response for anything that
diverges. The skill filters by `confirmed_by_partner` and seeds verify_queue.

NOT a verifier. Flags candidates; the human (or MCP's send_http1_request under
HITL) confirms.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import secrets
import sys
import time
from collections import Counter
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import safety  # noqa: E402

FUZZ_MARKER = "FUZZ"

# Classification probes, aligned to Kettle's Backslash-Powered Scanning (2016):
# we do NOT fire a canned payload list. Each probe is one half of a PAIR. The
# "partner" is a near-identical twin that should behave like the baseline IF the
# input is NOT reaching a parser as code. A probe that diverges from baseline
# while its partner reverts to baseline is high-signal — that asymmetry is what
# separates a real parser from a WAF block, a rate-limit, or a random 500 (all of
# which react the same to a probe and its near-identical twin).
#
# pair_type documents how the partner is built and why its reversion is proof:
#   escape  — partner escapes/doubles the metachar ('  -> \' );   reversion => raw char parsed as code
#   numeric — partner is the error-free numeric twin (7/0 -> 7/1); reversion => evaluated as a number
#   balance — partner rebalances the delimiter (${{ -> $}} );      reversion => reached an interpolation parser
#   arith   — SSTI confirm; the real signal is "49" reflected in the body (see arith_hit below)
#
# Robustness around the pair (see run()): each string-context probe is wrapped in a
# random z-sentinel so reflections are countable and the baseline differs from the
# probe by exactly one metacharacter; numeric probes stay bare. Every request carries
# a cache-buster. Every fire — baselines, probes and partners, each repeated --repeat
# times — goes into ONE list that is shuffled before anything is sent (complete
# interleave), and the modal response per bucket is the representative. So a cached
# page, a fixed-sequence fingerprint, a cold/warm position bias, or an app that
# alternates between two responses can't fake a divergence.
#
# NOT replicated here: Backslash's adaptive second stage — permuting concatenation /
# function-call payloads off each response to PROVE exploitation, not just presence
# (e.g. z'||'z rebuilds, z'||abs(1)||'z calls a function). That escalation is handed
# to the verify step (an agent loop, or a human under HITL), not done in this script.
PROBES: list[tuple[str, str, str, str]] = [
    # (name,            probe,       partner,      pair_type)
    ("sql_quote",       "'",         "\\'",        "escape"),
    ("sql_quote_alt",   "'",         "''",         "escape"),
    ("sql_dquote",      "\"",        "\\\"",       "escape"),
    ("backslash",       "\\",        "\\\\",       "escape"),
    ("null_byte",       "%00",       "%2500",      "escape"),
    ("sql_number",      "7/0",       "7/1",        "numeric"),
    ("sql_orderby",     ",99",       ",1",         "numeric"),
    ("interp_dollar",   "${{",       "$}}",        "balance"),
    ("interp_hash",     "#{{",       "#}}",        "balance"),
    ("ssti_dollar",     "${7*7}",    "$${7*7}",    "arith"),
    ("ssti_mustache",   "{{7*7}}",   "{{z7*7}}",   "arith"),
]


@dataclass
class Response:
    status: int
    length: int
    latency_ms: int
    body_head: str = ""   # first 512 chars — reflection detection only
    word_hash: str = ""

    @classmethod
    def from_httpx(cls, r: httpx.Response, latency_ms: int) -> "Response":
        body = r.text
        head = body[:512]
        words = sorted(set(re.findall(r"[A-Za-z0-9_]+", body.lower())))
        wh = hashlib.sha1(("\n".join(words)).encode()).hexdigest()[:12]
        return cls(
            status=r.status_code,
            length=len(body),
            latency_ms=latency_ms,
            body_head=head,
            word_hash=wh,
        )


@dataclass
class Finding:
    probe: str
    payload: str
    pair_type: str = ""
    baseline_range: dict[str, Any] = field(default_factory=dict)
    probe_response: dict[str, Any] = field(default_factory=dict)
    partner_response: dict[str, Any] | None = None
    delta: list[str] = field(default_factory=list)
    confirmed_by_partner: bool = False
    arithmetic_reflected: bool = False


def len_bucket(n: int) -> int:
    """Length bucket: ±10% tolerance. Returns the bucket index."""
    if n < 10:
        return n
    return int(n // max(1, n * 0.1))


def latency_bucket(ms: int) -> str:
    if ms < 250:
        return "fast"
    if ms < 1000:
        return "normal"
    if ms < 3000:
        return "slow"
    return "very_slow"


def signature(r: Response) -> tuple[int, int, str, str]:
    return (r.status, len_bucket(r.length), latency_bucket(r.latency_ms), r.word_hash)


def fire(client: httpx.Client, url: str, method: str, body: str | None,
         headers: dict[str, str], cache_bust: bool = True) -> Response:
    # Cache-buster: a unique param per request so a cached "random" page cannot
    # masquerade as a stable baseline. It rides in the query string, harmless to
    # the injection point itself (which lives in the FUZZ marker, not here).
    if cache_bust:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}__cb={secrets.token_hex(4)}"
    t0 = time.monotonic()
    if method == "GET":
        r = client.get(url, headers=headers)
    elif method == "POST":
        r = client.post(url, content=body, headers=headers)
    elif method == "PUT":
        r = client.put(url, content=body, headers=headers)
    else:
        raise ValueError(f"unsupported method: {method}")
    dt = int((time.monotonic() - t0) * 1000)
    return Response.from_httpx(r, dt)


def fire_repeat(client: httpx.Client, url: str, method: str, body: str | None,
                headers: dict[str, str], n: int, rate_sleep: float,
                cache_bust: bool) -> list[Response]:
    """Fire the same request n times (each cache-busted) to sample variance."""
    out: list[Response] = []
    for _ in range(max(1, n)):
        out.append(fire(client, url, method, body, headers, cache_bust))
        time.sleep(rate_sleep)
    return out


def representative(responses: list[Response]) -> Response:
    """Modal response across repeats: resists a one-off fluke and an app that
    alternates between two responses — the mode is the dominant shape."""
    sigs = [signature(r) for r in responses]
    mode = Counter(sigs).most_common(1)[0][0]
    for r in responses:
        if signature(r) == mode:
            return r
    return responses[0]


def substitute(template: str, probe: str) -> str:
    return template.replace(FUZZ_MARKER, probe)


def wrap_for(pair_type: str, sentinel: str, payload: str) -> str:
    """Sentinel-wrap string-context probes (escape / balance / arith): the marker
    makes reflections countable and keeps the baseline exactly one metacharacter
    away from the probe. Numeric/positional probes stay bare — a sentinel would
    destroy the numeric context they test (id=7/0, ORDER BY ,99). `literal`
    probes (behaviour analysis) also stay bare — they are whole values (an id, a
    role, a price), not metacharacters spliced into a string context."""
    if pair_type in ("numeric", "literal"):
        return payload
    return f"{sentinel}{payload}{sentinel}"


def load_probes(path: str) -> list[tuple[str, str, str, str]]:
    """Load a custom probe set for behaviour analysis from a JSON file.

    Format: a JSON array of 4-element arrays `[name, probe, partner, pair_type]`.
    `partner` is the control twin that SHOULD behave like the baseline; a probe
    that diverges while its partner reverts is the high-signal pair. `pair_type`
    is usually `literal` for behaviour probes (bare value, no sentinel wrap);
    `numeric`, `escape`, `balance`, `arith` are also accepted for mixed sets.

    Validation is strict — a malformed probe file is a hard error, not a silent
    skip, so a behaviour pass never fires a half-formed set.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not raw:
        raise ValueError("probes file must be a non-empty JSON array")
    valid_types = {"literal", "numeric", "escape", "balance", "arith"}
    out: list[tuple[str, str, str, str]] = []
    for i, row in enumerate(raw):
        if not isinstance(row, (list, tuple)) or len(row) != 4:
            raise ValueError(f"probe {i}: expected [name, probe, partner, pair_type]")
        name, probe, partner, pair_type = row
        if not all(isinstance(x, str) for x in (name, probe, partner, pair_type)):
            raise ValueError(f"probe {i}: all four fields must be strings")
        if pair_type not in valid_types:
            raise ValueError(
                f"probe {i}: pair_type {pair_type!r} not in {sorted(valid_types)}"
            )
        out.append((name, probe, partner, pair_type))
    return out


def diff(baseline_sigs: list[tuple], probe_sig: tuple, br: Response, pr: Response) -> list[str]:
    deltas: list[str] = []
    bstatus = {s[0] for s in baseline_sigs}
    bbucket = {s[1] for s in baseline_sigs}
    blat = {s[2] for s in baseline_sigs}
    bhash = {s[3] for s in baseline_sigs}

    if probe_sig[0] not in bstatus:
        deltas.append(f"status {pr.status} not in baseline {sorted(bstatus)}")
    if probe_sig[1] not in bbucket:
        deltas.append(f"length {pr.length} out of baseline band")
    if probe_sig[2] not in blat:
        deltas.append(f"latency {pr.latency_ms}ms ({probe_sig[2]}) off baseline")
    if probe_sig[3] not in bhash:
        deltas.append("body content shape changed")
    return deltas


ERROR_TOKENS = [
    re.compile(r"\b(SQL syntax|ORA-\d+|PG::|psycopg|mysql_|unclosed quot)", re.I),
    re.compile(r"\b(Traceback|at [a-zA-Z_.]+\(.*:\d+\)|Exception in thread)", re.I),
    re.compile(r"\b(Whitelabel Error|SpringApplication|DispatcherServlet)", re.I),
    re.compile(r"\b(Jinja|Twig|Freemarker|Velocity|ERB|Mustache)\b", re.I),
]


def error_tokens(body: str) -> list[str]:
    hits = []
    for pat in ERROR_TOKENS:
        m = pat.search(body)
        if m:
            hits.append(m.group(0))
    return hits


def run(args: argparse.Namespace) -> int:
    # Scope enforcement — refuse to fuzz hosts the engagement didn't load.
    if args.scope:
        safety.load_scope(args.scope.split(","))
    try:
        safety.check_in_scope(args.url.replace(FUZZ_MARKER, "SAFE"))
    except safety.SafetyBlock as e:
        print(f"BLOCKED: {e}", file=sys.stderr)
        return 2

    if FUZZ_MARKER not in args.url and FUZZ_MARKER not in (args.body or ""):
        print(f"ERROR: no {FUZZ_MARKER} marker in --url or --body", file=sys.stderr)
        return 2

    # Probe set: built-in injection PROBES by default, or a caller-supplied
    # behaviour-analysis set via --probes-file. A bad file is fatal (hard error
    # above propagates), never a silent fall-back to the injection set.
    if args.probes_file:
        try:
            probes = load_probes(args.probes_file)
        except (OSError, ValueError, json.JSONDecodeError) as e:
            print(f"ERROR: --probes-file: {e}", file=sys.stderr)
            return 2
    else:
        probes = PROBES

    headers = {}
    if args.header:
        for h in args.header:
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip()

    rate_sleep = 1.0 / args.rl if args.rl > 0 else 0
    cache_bust = not args.no_cache_bust
    sentinel = args.sentinel or ("z" + secrets.token_hex(2))

    with httpx.Client(timeout=args.timeout, verify=not args.insecure,
                      follow_redirects=False) as client:
        # COMPLETE INTERLEAVE. Every fire — each baseline, each probe, each
        # partner — goes into ONE list that is shuffled before anything is sent.
        # So baselines, probes and twins are sprayed through the whole scan in
        # random order: no fixed sequence to fingerprint, no probe permanently
        # stuck in the cold-first / degraded-last slot, and a strictly-alternating
        # backend can't line its A/B rhythm up with a single pair — every bucket
        # samples both phases. Cost: partners fire even for boring probes, so this
        # sends more requests than an adaptive pass — tune with --repeat / --rl.
        #
        # Baselines are keyed by "safe" input: sentinel-wrapped probes compare
        # against the sentinel alone (sentinel+sentinel); bare numeric probes
        # against the empty value.
        specs = []  # (name, probe, partner, pair_type, probe_val, partner_val, safe_val)
        safe_vals: set[str] = set()
        for name, probe, partner, pair_type in probes:
            probe_val = wrap_for(pair_type, sentinel, probe)
            partner_val = wrap_for(pair_type, sentinel, partner)
            safe_val = wrap_for(pair_type, sentinel, "")
            safe_vals.add(safe_val)
            specs.append((name, probe, partner, pair_type, probe_val, partner_val, safe_val))

        def req_for(val: str) -> tuple[str, str | None]:
            return (substitute(args.url, val),
                    substitute(args.body, val) if args.body else None)

        # Build the single shuffled fire list, bucketed by (kind, key).
        tasks: list[tuple[tuple, str, str | None]] = []
        for sv in safe_vals:
            u, b = req_for(sv)
            tasks += [(("baseline", sv), u, b)] * args.baseline
        for name, _p, _pa, _pt, pval, paval, _sv in specs:
            pu, pb = req_for(pval)
            qu, qb = req_for(paval)
            tasks += [(("probe", name), pu, pb)] * args.repeat
            tasks += [(("partner", name), qu, qb)] * args.repeat
        random.shuffle(tasks)

        buckets: dict[tuple, list[Response]] = {}
        for key, u, b in tasks:
            try:
                r = fire(client, u, args.method, b, headers, cache_bust)
            except Exception as e:
                print(f"skip {key}: {e}", file=sys.stderr)
                continue
            buckets.setdefault(key, []).append(r)
            time.sleep(rate_sleep)

        # Analyse per probe from the de-interleaved buckets. The modal response
        # per bucket is the representative; baseline attributes are compared as
        # sets (see diff()), so an alternating app's extra shapes are all "normal".
        findings: list[Finding] = []
        for name, probe, partner, pair_type, probe_val, partner_val, safe_val in specs:
            baseline = buckets.get(("baseline", safe_val), [])
            probe_hits = buckets.get(("probe", name), [])
            partner_hits = buckets.get(("partner", name), [])
            if not baseline or not probe_hits:
                continue
            baseline_sigs = [signature(r) for r in baseline]
            pr = representative(probe_hits)

            delta = diff(baseline_sigs, signature(pr), baseline[0], pr)

            # Reflection-aware (sentinel-based): if our marker is echoed into the
            # body more than baseline, a body-shape-only delta is just reflection.
            base_refl = max((b.body_head.count(sentinel) for b in baseline), default=0)
            reflected = sentinel in probe_val and pr.body_head.count(sentinel) > base_refl
            if reflected and delta == ["body content shape changed"]:
                delta = []

            # Arithmetic confirm: SSTI probe whose '49' shows up only after the fire.
            arith_hit = False
            if "7*7" in probe and "49" in pr.body_head and all(
                "49" not in b.body_head for b in baseline
            ):
                arith_hit = True
                delta.append("arithmetic reflection: '49' present only after SSTI probe")

            # Error-token leakage
            etok = error_tokens(pr.body_head)
            if etok:
                delta.append(f"error tokens: {etok}")

            if not delta:
                continue

            # Partner confirm: if the twin's modal shape reverts to baseline, the
            # probe's metacharacter was parsed as code.
            partr = representative(partner_hits) if partner_hits else None
            confirmed = False
            if partr is not None:
                confirmed = len(diff(baseline_sigs, signature(partr), baseline[0], partr)) == 0

            findings.append(Finding(
                probe=name,
                payload=probe_val,
                pair_type=pair_type,
                baseline_range={
                    "sentinel": sentinel,
                    "status": sorted({s[0] for s in baseline_sigs}),
                    "length": [b.length for b in baseline],
                    "latency_ms": [b.latency_ms for b in baseline],
                },
                probe_response=asdict(pr),
                partner_response=asdict(partr) if partr else None,
                delta=delta,
                confirmed_by_partner=confirmed,
                arithmetic_reflected=arith_hit,
            ))

    findings.sort(key=lambda f: (f.arithmetic_reflected, f.confirmed_by_partner, len(f.delta)),
                  reverse=True)

    out = Path(args.out).resolve() if args.out else None
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8") as fh:
            for f in findings:
                fh.write(json.dumps(asdict(f)) + "\n")

    summary = {
        "url": args.url,
        "method": args.method,
        "sentinel": sentinel,
        "baseline_n": args.baseline,
        "repeat": args.repeat,
        "cache_bust": cache_bust,
        "probes_fired": len(probes),
        "findings": len(findings),
        "confirmed": sum(1 for f in findings if f.confirmed_by_partner),
        "arithmetic": sum(1 for f in findings if f.arithmetic_reflected),
        "out": str(out) if out else None,
    }
    print(json.dumps(summary, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="diff_fuzz",
        description="Adaptive injection-surface discovery via differential response analysis.")
    ap.add_argument("--url", required=True, help=f"URL with {FUZZ_MARKER} marker")
    ap.add_argument("--method", default="GET", choices=["GET", "POST", "PUT"])
    ap.add_argument("--body", default=None, help=f"request body with {FUZZ_MARKER} marker")
    ap.add_argument("--header", action="append", default=[],
                    help="additional header, 'Name: value'; repeatable")
    ap.add_argument("--baseline", type=int, default=3, help="baseline samples (default 3)")
    ap.add_argument("--repeat", type=int, default=3,
                    help="fires per probe/partner; modal response wins, resists flukes "
                         "and alternating apps (default 3)")
    ap.add_argument("--no-cache-bust", action="store_true",
                    help="disable the per-request cache-buster (__cb) query param")
    ap.add_argument("--sentinel", default=None,
                    help="override the random z-sentinel that wraps string-context probes")
    ap.add_argument("--probes-file", default=None,
                    help="JSON array of [name, probe, partner, pair_type] for "
                         "behaviour analysis; replaces the built-in injection probes")
    ap.add_argument("--rl", type=float, default=5, help="rate limit req/s (default 5)")
    ap.add_argument("--timeout", type=float, default=15)
    ap.add_argument("--insecure", action="store_true", help="skip TLS verify")
    ap.add_argument("--scope", default=None, help="comma-separated hosts to load into scope")
    ap.add_argument("--out", default=None, help="JSONL output path")
    args = ap.parse_args()
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
