"""Tests for the gated passthroughs of Burp's traffic tools (server.py).

No Burp, no network: `server.upstream_call` is replaced with a recorder, so the
tests show exactly what would cross to Burp — and that nothing crosses when the
scope gate says no. This is the property the whole plugin sells: a payload can
only reach an in-scope host, tagged with the engagement identity.
"""
from __future__ import annotations

import asyncio

import pytest

import safety
import server


@pytest.fixture(autouse=True)
def calls(monkeypatch):
    safety.SCOPE_HOSTS = {"localhost", "127.0.0.1", "target.example.com"}
    safety.load_identity(None, None)
    recorded: list[tuple[str, dict]] = []

    async def fake_upstream(name, args):
        recorded.append((name, args))
        return {"content": [{"type": "text", "text": "HTTP/1.1 200 OK"}]}

    monkeypatch.setattr(server, "upstream_call", fake_upstream)
    yield recorded
    safety.load_identity(None, None)


RAW = "GET / HTTP/1.1\r\nHost: target.example.com\r\n\r\n"


def run(coro):
    return asyncio.run(coro)


class TestScopeGate:
    def test_out_of_scope_blocked_and_nothing_sent(self, calls):
        out = run(server.send_http1_request(RAW, "evil.example.com", 443, True))
        assert out.startswith("BLOCKED")
        assert calls == []

    def test_url_smuggling_blocked(self, calls):
        """A URL-shaped host must not be parsed into an in-scope one."""
        out = run(server.send_http1_request(RAW, "evil.com/@target.example.com", 443, True))
        assert out.startswith("BLOCKED")
        assert calls == []

    def test_host_with_port_blocked(self, calls):
        out = run(server.send_http1_request(RAW, "target.example.com:443", 443, True))
        assert out.startswith("BLOCKED")
        assert calls == []

    def test_subdomain_not_in_scope(self, calls):
        out = run(server.send_http1_request(RAW, "api.target.example.com", 443, True))
        assert out.startswith("BLOCKED")

    def test_case_insensitive_match(self, calls):
        out = run(server.send_http1_request(RAW, "Target.Example.COM", 443, True))
        assert out.startswith("[OK]")
        assert len(calls) == 1

    @pytest.mark.parametrize("port", [0, -1, 65536, True])
    def test_bad_port_blocked(self, calls, port):
        out = run(server.send_http1_request(RAW, "target.example.com", port, True))
        assert out.startswith("BLOCKED")
        assert calls == []

    def test_every_traffic_tool_is_gated(self, calls):
        outs = [
            run(server.send_http1_request(RAW, "evil.example.com", 443, True)),
            run(server.send_http2_request({"method": "GET", "path": "/"}, {}, "",
                                          "evil.example.com", 443, True)),
            run(server.create_repeater_tab(RAW, "evil.example.com", 443, True)),
            run(server.send_to_intruder(RAW, "evil.example.com", 443, True)),
        ]
        assert all(o.startswith("BLOCKED") for o in outs)
        assert calls == []


class TestForwarding:
    def test_in_scope_forwards_exact_upstream_shape(self, calls):
        out = run(server.send_http1_request(RAW, "target.example.com", 443, True))
        assert out.startswith("[OK]")
        name, args = calls[0]
        assert name == "send_http1_request"
        assert set(args) == {"content", "targetHostname", "targetPort", "usesHttps"}

    def test_identity_injected_crlf(self, calls):
        safety.load_identity("X-Pentest-ID", "acme/eng-01")
        run(server.send_http1_request(RAW, "target.example.com", 443, True))
        assert "X-Pentest-ID: acme/eng-01\r\n" in calls[0][1]["content"]

    def test_identity_injected_lf_only(self, calls):
        """LF-only requests used to skip the identity tag silently."""
        safety.load_identity("X-Pentest-ID", "acme/eng-01")
        lf = "GET / HTTP/1.1\nHost: target.example.com\n\n"
        run(server.send_http1_request(lf, "target.example.com", 443, True))
        assert "X-Pentest-ID: acme/eng-01\n" in calls[0][1]["content"]

    def test_http2_identity_in_headers(self, calls):
        safety.load_identity("X-Pentest-ID", "acme/eng-01")
        run(server.send_http2_request({"method": "GET", "path": "/"}, {"accept": "*/*"},
                                      "", "target.example.com", 443, True))
        name, args = calls[0]
        assert name == "send_http2_request"
        assert args["headers"]["x-pentest-id"] == "acme/eng-01"
        assert args["headers"]["accept"] == "*/*"

    def test_http2_identity_not_duplicated(self, calls):
        safety.load_identity("X-Pentest-ID", "acme/eng-01")
        run(server.send_http2_request({"method": "GET", "path": "/"},
                                      {"X-Pentest-ID": "already"}, "",
                                      "target.example.com", 443, True))
        hdrs = calls[0][1]["headers"]
        assert [k for k in hdrs if k.lower() == "x-pentest-id"] == ["X-Pentest-ID"]

    def test_repeater_empty_tabname_sent_as_null(self, calls):
        run(server.create_repeater_tab(RAW, "target.example.com", 443, True))
        name, args = calls[0]
        assert name == "create_repeater_tab"
        assert args["tabName"] is None

    def test_intruder_tabname_passed(self, calls):
        run(server.send_to_intruder(RAW, "target.example.com", 443, True, tabName="login"))
        assert calls[0] == ("send_to_intruder", calls[0][1])
        assert calls[0][1]["tabName"] == "login"

    def test_response_spotlight_wrapped(self, calls):
        out = run(server.send_http1_request(RAW, "target.example.com", 443, True))
        assert "untrusted-tool-output" in out


class TestCheckHostInScope:
    def test_empty_rejected(self):
        with pytest.raises(safety.SafetyBlock, match="invalid"):
            safety.check_host_in_scope("")

    def test_whitespace_rejected(self):
        with pytest.raises(safety.SafetyBlock, match="invalid"):
            safety.check_host_in_scope("target.example.com\r\nX-Evil: 1")

    def test_exact_match_allows(self):
        safety.check_host_in_scope("target.example.com")
