"""Every MCP tool carries title + annotations (Anthropic Software Directory
Policy 5E), and the hints stay consistent with what the tools actually do.
"""
from __future__ import annotations

import asyncio

import server

TRAFFIC = {"http_get", "send_http1_request", "send_http2_request",
           "replay_history", "ws_probe"}


def _tools():
    return {t.name: t for t in asyncio.run(server.mcp.list_tools())}


def test_every_registered_tool_has_metadata():
    tools = _tools()
    assert set(tools) == set(server._TOOL_META)


def test_every_tool_annotated():
    for name, t in _tools().items():
        a = t.annotations
        assert t.title, name
        assert a is not None, name
        assert a.read_only_hint is not None, name
        assert a.destructive_hint is not None, name
        assert len(name) <= 64, name


def test_traffic_tools_are_open_world_and_not_read_only():
    tools = _tools()
    for name in TRAFFIC:
        a = tools[name].annotations
        assert a.open_world_hint is True, name
        assert a.read_only_hint is False, name


def test_payload_tools_marked_destructive():
    tools = _tools()
    for name in ("send_http1_request", "send_http2_request", "replay_history", "ws_probe"):
        assert tools[name].annotations.destructive_hint is True, name


def test_read_only_tools_do_not_claim_destruction():
    for name, t in _tools().items():
        if t.annotations.read_only_hint:
            assert t.annotations.destructive_hint is False, name
            assert name not in TRAFFIC, name
