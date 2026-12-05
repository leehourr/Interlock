"""Unit tests for tools/diff_fuzz.py — the differential-analysis engine.

No network. Covers the pure helpers and the behaviour-analysis probe loader
(the `--probes-file` generalization). The HTTP firing path is exercised against
live targets under HITL, not here.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import diff_fuzz  # noqa: E402


class TestWrapFor:
    def test_literal_stays_bare(self):
        """Behaviour probes are whole values — no sentinel wrap."""
        assert diff_fuzz.wrap_for("literal", "zz", "admin") == "admin"

    def test_numeric_stays_bare(self):
        assert diff_fuzz.wrap_for("numeric", "zz", "7/0") == "7/0"

    def test_string_context_is_wrapped(self):
        assert diff_fuzz.wrap_for("escape", "zz", "'") == "zz'zz"
        assert diff_fuzz.wrap_for("balance", "zz", "${{") == "zz${{zz"


class TestLoadProbes:
    def _write(self, tmp_path, obj):
        p = tmp_path / "probes.json"
        p.write_text(json.dumps(obj), encoding="utf-8")
        return str(p)

    def test_valid_behaviour_set(self, tmp_path):
        path = self._write(tmp_path, [["role", "admin", "user", "literal"]])
        probes = diff_fuzz.load_probes(path)
        assert probes == [("role", "admin", "user", "literal")]

    def test_multiple_rows(self, tmp_path):
        path = self._write(tmp_path, [
            ["role", "admin", "user", "literal"],
            ["price", "0", "1", "numeric"],
        ])
        assert len(diff_fuzz.load_probes(path)) == 2

    def test_empty_array_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="non-empty"):
            diff_fuzz.load_probes(self._write(tmp_path, []))

    def test_not_a_list_rejected(self, tmp_path):
        with pytest.raises(ValueError):
            diff_fuzz.load_probes(self._write(tmp_path, {"role": "admin"}))

    def test_wrong_row_length_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="probe 0"):
            diff_fuzz.load_probes(self._write(tmp_path, [["role", "admin", "user"]]))

    def test_non_string_field_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="must be strings"):
            diff_fuzz.load_probes(self._write(tmp_path, [["role", 1, "user", "literal"]]))

    def test_bad_pair_type_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="pair_type"):
            diff_fuzz.load_probes(self._write(tmp_path, [["r", "a", "b", "bogus"]]))

    def test_malformed_json_rejected(self, tmp_path):
        p = tmp_path / "probes.json"
        p.write_text("{not json", encoding="utf-8")
        # json.JSONDecodeError is a ValueError subclass.
        with pytest.raises(ValueError):
            diff_fuzz.load_probes(str(p))


class TestSignatureHelpers:
    def test_len_bucket_small_values_pass_through(self):
        assert diff_fuzz.len_bucket(5) == 5

    def test_latency_buckets(self):
        assert diff_fuzz.latency_bucket(100) == "fast"
        assert diff_fuzz.latency_bucket(500) == "normal"
        assert diff_fuzz.latency_bucket(2000) == "slow"
        assert diff_fuzz.latency_bucket(5000) == "very_slow"

    def test_representative_picks_modal_shape(self):
        a = diff_fuzz.Response(status=200, length=100, latency_ms=50, word_hash="aaa")
        b = diff_fuzz.Response(status=500, length=999, latency_ms=50, word_hash="bbb")
        # Two 200s, one 500 → the modal (representative) is a 200.
        rep = diff_fuzz.representative([a, a, b])
        assert rep.status == 200
