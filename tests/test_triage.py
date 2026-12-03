"""Unit tests for triage.py — the nuclei false-positive + noise filter."""
from __future__ import annotations

import json

import triage


def row(template_id, severity="medium", tags=None, matched="https://t.test/x",
        extracted=None, interaction=None, matcher_status=True, name=""):
    return {
        "template-id": template_id,
        "info": {"name": name or template_id, "severity": severity,
                 "tags": tags or []},
        "matched-at": matched,
        "matcher-status": matcher_status,
        "extracted-results": extracted or [],
        "interaction": interaction,
    }


class TestNoiseFilter:
    def test_drops_builtin_noise_id(self):
        rows = [row("tech-detect", severity="info"),
                row("sqli-error", severity="high")]
        cands, stats = triage.triage(rows)
        assert stats["dropped_noise"] >= 1
        assert all(c["type"] != "tech-detect" for c in cands)

    def test_drops_info_by_default(self):
        rows = [row("some-info", severity="info")]
        cands, stats = triage.triage(rows)
        assert stats["dropped_info"] == 1
        assert cands == []

    def test_keep_info_flag(self):
        rows = [row("some-info", severity="info", tags=["exposure"])]
        cands, stats = triage.triage(rows, keep_info=True)
        assert stats["dropped_info"] == 0
        assert len(cands) == 1

    def test_drops_matcher_false(self):
        rows = [row("x", matcher_status=False)]
        _, stats = triage.triage(rows)
        assert stats["dropped_matcher_false"] == 1

    def test_engagement_noise_override(self):
        rows = [row("custom-noisy", severity="medium")]
        cands, stats = triage.triage(rows, noise_ids={"custom-noisy"})
        assert stats["dropped_noise"] == 1
        assert cands == []


class TestDedupeAndRouting:
    def test_same_template_same_host_dedupes(self):
        rows = [row("cve-x", severity="high", matched="https://t.test/a"),
                row("cve-x", severity="high", matched="https://t.test/b"),
                row("cve-x", severity="high", matched="https://t.test/c")]
        cands, stats = triage.triage(rows)
        assert stats["groups"] == 1          # one row, not three
        assert len(cands) == 1

    def test_oob_interaction_auto_confirmed(self):
        rows = [row("ssrf-oob", severity="high", interaction="dns",
                    tags=["ssrf", "oob"])]
        cands, _ = triage.triage(rows)
        assert cands[0]["status"] == "confirmed"
        assert cands[0]["auto_confirmed"] is True

    def test_high_with_evidence_confirmed(self):
        rows = [row("rce", severity="critical", extracted=["uid=0(root)"])]
        cands, stats = triage.triage(rows)
        assert cands[0]["status"] == "confirmed"
        assert stats["confirmed"] == 1

    def test_medium_needs_verify(self):
        rows = [row("reflected-xss", severity="medium")]
        cands, stats = triage.triage(rows)
        assert cands[0]["status"] == "pending"
        assert stats["needs_verify"] == 1

    def test_out_of_scope_dropped(self):
        rows = [row("cve-x", severity="high", matched="https://evil.test/x")]
        _, stats = triage.triage(rows, in_scope_hosts={"t.test"})
        assert stats["dropped_out_of_scope"] == 1


class TestParse:
    def test_jsonl(self):
        text = "\n".join(json.dumps(row("a", severity="high")) for _ in range(2))
        rows = triage.parse_jsonl(text)
        assert len(rows) == 2

    def test_json_array(self):
        text = json.dumps([row("a"), row("b")])
        assert len(triage.parse_jsonl(text)) == 2

    def test_bad_lines_skipped(self):
        text = json.dumps(row("a")) + "\nnot json\n" + json.dumps(row("b"))
        assert len(triage.parse_jsonl(text)) == 2

    def test_tags_as_string(self):
        r = row("x", severity="info", tags="tech,fingerprint")
        # all tags are noise -> dropped
        _, stats = triage.triage([r], keep_info=True)
        assert stats["dropped_noise"] == 1
