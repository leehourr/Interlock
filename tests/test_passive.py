"""Unit tests for passive.py — the read-only proxy-history analyzer.

Pure analysis: no Burp, no network. Each detector gets a crafted history item
and we assert on the candidate it emits. The watermark/merge dedupe is tested
against a tmp engagement.
"""
from __future__ import annotations

import importlib

import pytest

import passive
import persist
import safety


def item(request="", response="", url="", method="GET", status=None):
    return {"request": request, "response": response, "url": url,
            "method": method, "status": status}


RESP_HTML = (
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "\r\n"
    "<html><body>{body}</body></html>"
)


class TestDetectors:
    def test_sql_error(self):
        resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/html\r\n\r\n" \
               "SQLITE_ERROR: unrecognized token near \"'\""
        c = passive.analyze_item(item(response=resp, url="https://t.test/search?q='"))
        assert any(x["type"] == "sqli" and x["severity_hint"] == "high" for x in c)

    def test_stack_trace(self):
        resp = "HTTP/1.1 500 X\r\nContent-Type: text/html\r\n\r\n" \
               "Traceback (most recent call last):\n  File x"
        c = passive.analyze_item(item(response=resp, url="https://t.test/x"))
        assert any(x["type"] == "error-disclosure" for x in c)

    def test_secret_redacted(self):
        resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" \
               "{\"key\":\"AKIAIOSFODNN7EXAMPLE\"}"
        c = passive.analyze_item(item(response=resp, url="https://t.test/cfg"))
        sec = [x for x in c if x["type"] == "secret-exposure"]
        assert sec
        # the raw secret must NOT appear verbatim in evidence
        assert "AKIAIOSFODNN7EXAMPLE" not in sec[0]["evidence"]
        assert "aws_access_key" in sec[0]["evidence"]

    def test_reflection(self):
        payload = "canary123"
        resp = RESP_HTML.format(body=f"you searched {payload}")
        c = passive.analyze_item(
            item(response=resp, url=f"https://t.test/s?q={payload}")
        )
        refl = [x for x in c if x["type"] == "xss"]
        assert refl and refl[0]["param"] == "q"

    def test_no_reflection_when_value_absent(self):
        resp = RESP_HTML.format(body="nothing here")
        c = passive.analyze_item(item(response=resp, url="https://t.test/s?q=canary123"))
        assert not any(x["type"] == "xss" for x in c)

    def test_weak_cookie(self):
        resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n" \
               "Set-Cookie: sessionid=abc; Path=/\r\n\r\n<html></html>"
        c = passive.analyze_item(item(response=resp, url="https://t.test/"))
        ck = [x for x in c if x["type"] == "cookie-hardening"]
        assert ck and "HttpOnly" in ck[0]["signal"]

    def test_strong_cookie_clean(self):
        resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n" \
               "Set-Cookie: sessionid=abc; HttpOnly; Secure; SameSite=Lax\r\n\r\n<html></html>"
        c = passive.analyze_item(item(response=resp, url="https://t.test/"))
        assert not any(x["type"] == "cookie-hardening" for x in c)

    def test_missing_security_headers(self):
        resp = RESP_HTML.format(body="hi")
        c = passive.analyze_item(item(response=resp, url="https://t.test/"))
        sh = [x for x in c if x["type"] == "security-headers"]
        assert sh and "CSP" in sh[0]["signal"]

    def test_cors_wildcard_with_creds(self):
        resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" \
               "Access-Control-Allow-Origin: *\r\n" \
               "Access-Control-Allow-Credentials: true\r\n\r\n{}"
        c = passive.analyze_item(item(response=resp, url="https://t.test/api"))
        assert any(x["type"] == "cors" for x in c)

    def test_open_redirect(self):
        resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.test/\r\n\r\n"
        c = passive.analyze_item(
            item(response=resp, url="https://t.test/go?next=https://evil.test/")
        )
        assert any(x["type"] == "open-redirect" for x in c)

    def test_idor_hint_requires_auth(self):
        resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":42}"
        unauth = passive.analyze_item(
            item(request="GET /api/users/42 HTTP/1.1\r\nHost: t.test\r\n\r\n",
                 response=resp, url="https://t.test/api/users/42")
        )
        assert not any(x["type"] == "idor" for x in unauth)
        authed = passive.analyze_item(
            item(request="GET /api/users/42 HTTP/1.1\r\nHost: t.test\r\n"
                         "Authorization: Bearer x\r\n\r\n",
                 response=resp, url="https://t.test/api/users/42")
        )
        assert any(x["type"] == "idor" for x in authed)


class TestWatermarkAndDedupe:
    @pytest.fixture
    def eng(self, tmp_path, monkeypatch):
        monkeypatch.setattr(safety, "REPORTS_ROOT", tmp_path.resolve())
        safety.load_scope(["t.test"])
        persist.start_engagement("demo", "Demo", ["t.test"])
        yield "demo"

    def test_fingerprint_watermark_skips_seen(self, eng):
        it = item(response=RESP_HTML.format(body="hi"), url="https://t.test/")
        fresh1, seen1 = passive.filter_new(eng, [it])
        passive.save_seen(eng, seen1)
        assert len(fresh1) == 1
        fresh2, _ = passive.filter_new(eng, [it])
        assert fresh2 == []  # identical item is not re-analyzed

    def test_merge_dedupes_same_signal(self, eng):
        # Same missing-headers signal on two per-object URLs under one template.
        a = item(response=RESP_HTML.format(body="1"), url="https://t.test/u/1")
        b = item(response=RESP_HTML.format(body="2"), url="https://t.test/u/2")
        cands = passive.analyze([a, b])
        res = persist.merge_verify_queue(eng, cands)
        q = persist.read_verify_queue(eng, source="passive_hook")
        sh = [x for x in q if x["type"] == "security-headers"]
        assert len(sh) == 1            # /u/1 and /u/2 collapsed via {id}
        assert sh[0]["hits"] == 2
        assert res["new"] >= 1

    def test_merge_preserves_human_status(self, eng):
        a = item(response=RESP_HTML.format(body="1"), url="https://t.test/u/1")
        persist.merge_verify_queue(eng, passive.analyze([a]))
        q = persist.read_verify_queue(eng)
        # human marks one false positive
        row = q[0]
        row_id = row["id"]
        state = persist.read_state(eng)
        for r in state["verify_queue"]:
            if r["id"] == row_id:
                r["status"] = "false_positive"
        _write_state(eng, state)
        # re-merge same signal; status must stay false_positive
        persist.merge_verify_queue(eng, passive.analyze([a]))
        q2 = persist.read_verify_queue(eng)
        assert any(r["id"] == row_id and r["status"] == "false_positive" for r in q2)


def _write_state(eng, state):
    import yaml
    path = persist._state_path(eng)
    path.write_text(yaml.safe_dump(state, sort_keys=False), encoding="utf-8")


class TestPathTemplate:
    def test_numeric_collapse(self):
        assert persist.path_template("https://t.test/api/users/42?x=1") == "/api/users/{id}"

    def test_uuid_collapse(self):
        u = "https://t.test/o/3fa85f64-5717-4562-b3fc-2c963f66afa6/edit"
        assert persist.path_template(u) == "/o/{uuid}/edit"

    def test_plain_path(self):
        assert persist.path_template("https://t.test/search") == "/search"
