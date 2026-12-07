"""Unit tests for persist.py template loading.

The embedded fallback (`_EMBEDDED_TEMPLATE`) exists so a non-editable
`pip install` — which does not ship data files in this flat layout — can still
create engagements. It must stay in lockstep with the on-disk template; these
tests fail if the two ever drift.
"""
from __future__ import annotations

from pathlib import Path

import yaml

import persist


class TestEngagementTemplate:
    def test_embedded_matches_disk(self):
        """Embedded fallback parses to the same data as the on-disk template,
        so a pip-installed engagement is identical to an editable one."""
        disk = yaml.safe_load(persist.TEMPLATE_PATH.read_text(encoding="utf-8"))
        embedded = yaml.safe_load(persist._EMBEDDED_TEMPLATE)
        assert embedded == disk

    def test_load_template_prefers_disk(self):
        """When the file is present, _load_template returns its exact text."""
        assert persist.TEMPLATE_PATH.exists()
        assert persist._load_template() == persist.TEMPLATE_PATH.read_text(encoding="utf-8")

    def test_load_template_falls_back_when_missing(self, monkeypatch):
        """With the file absent (non-editable pip case), _load_template returns
        the embedded template and it still parses into a usable engagement."""
        monkeypatch.setattr(persist, "TEMPLATE_PATH", Path("does-not-exist-engagement.yaml"))
        text = persist._load_template()
        assert text == persist._EMBEDDED_TEMPLATE
        data = yaml.safe_load(text)
        assert "scope" in data and "phases" in data
