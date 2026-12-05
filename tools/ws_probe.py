"""ws_probe — minimal, scope-checked WebSocket probe.

Burp's MCP surface is HTTP-only: `send_http1_request` / `send_http2_request`
and the proxy-history readers, nothing for WebSocket. PortSwigger's Burp AT
ships a WebSocket skill; this is the free-stack counterpart — the harness's own
client, same pattern as `diff_fuzz` (direct library, not through the upstream
MCP).

It opens ONE connection to an in-scope `ws://` / `wss://` URL, sends the
caller-supplied text frames in order, collects the replies (capped), and hands
them back spotlight-wrapped. Every received frame is attacker-controlled content
bound for the LLM context, so each goes through `safety.spotlight_wrap` exactly
like an HTTP response body.

NOT a fuzz loop. One connection, a short scripted exchange, capped output. The
agent reasons over the replies and decides the next frame under per-call HITL
(`ws_probe` is in `safety.HITL_PER_CALL`). The scope gate is the same
`safety.check_in_scope` the HTTP tools use — `ws://` / `wss://` hosts are parsed
and matched identically, so an out-of-scope socket is refused before connect.

The `websockets` package is imported lazily inside `probe()` so the harness
still boots (and the pure helpers below still import) if it is absent.
"""
from __future__ import annotations

import asyncio
import ssl as ssl_module
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import safety  # noqa: E402

# Hard cap independent of the caller's max_frames — a chatty or hostile server
# cannot make us buffer unboundedly.
HARD_FRAME_CAP = 200


def handshake_headers() -> dict[str, str]:
    """Identity header for the WS upgrade handshake, if one is loaded.

    The client whitelists this grep-able tag so their blue team can filter our
    traffic out of the SIEM — the same contract as the HTTP path, carried on the
    opening handshake instead of spliced into a raw request.
    """
    if safety.IDENTITY_HEADER_NAME and safety.IDENTITY_HEADER_VALUE:
        return {safety.IDENTITY_HEADER_NAME: safety.IDENTITY_HEADER_VALUE}
    return {}


def wrap_frames(frames: list[str]) -> tuple[list[dict[str, Any]], bool]:
    """Spotlight-wrap each received frame. Returns (wrapped_rows, any_quarantined).

    Pure — no socket. One row per frame: the wrapped text (cap + untrusted-output
    tag applied by safety.spotlight_wrap) and whether that frame tripped a
    prompt-injection pattern.
    """
    rows: list[dict[str, Any]] = []
    any_q = False
    for i, frame in enumerate(frames):
        wrapped, quarantined = safety.spotlight_wrap(frame.encode("utf-8", errors="replace"))
        any_q = any_q or quarantined
        rows.append(
            {
                "index": i,
                "quarantined": quarantined,
                "text": wrapped.decode("utf-8", errors="replace"),
            }
        )
    return rows, any_q


def _frame_to_text(frame: Any) -> str:
    """Normalize a received frame (str or bytes) to text for wrapping."""
    if isinstance(frame, bytes):
        return frame.decode("utf-8", errors="replace")
    return str(frame)


async def probe(
    url: str,
    messages: list[str],
    recv_timeout: float = 3.0,
    max_frames: int = 20,
    open_timeout: float = 10.0,
    insecure: bool = False,
) -> dict[str, Any]:
    """Open one WebSocket connection, send `messages`, collect replies.

    Scope-checked (`safety.check_in_scope`) before any connect. Returns a dict
    the MCP tool serializes. On any error (out of scope, missing dependency,
    connect/handshake failure) returns `{"error": "..."}` and fires nothing.
    """
    try:
        safety.check_in_scope(url)
    except safety.SafetyBlock as e:
        return {"error": f"BLOCKED: {e}"}

    try:
        import websockets  # lazy — keeps the harness booting without the dep
    except ImportError:
        return {"error": "websockets package not installed (pip install websockets)"}

    cap = max(1, min(int(max_frames), HARD_FRAME_CAP))

    ssl_ctx = None
    if url.lower().startswith("wss://") and insecure:
        ssl_ctx = ssl_module.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl_module.CERT_NONE

    headers = handshake_headers()
    received: list[str] = []
    try:
        # websockets renamed the header kwarg (extra_headers -> additional_headers
        # in v12). Try the current name, fall back for older installs.
        connect_kwargs: dict[str, Any] = {"open_timeout": open_timeout, "close_timeout": 5}
        if ssl_ctx is not None:
            connect_kwargs["ssl"] = ssl_ctx
        try:
            conn = websockets.connect(url, additional_headers=headers, **connect_kwargs)
        except TypeError:
            conn = websockets.connect(url, extra_headers=headers, **connect_kwargs)

        async with conn as ws:
            for m in messages:
                await ws.send(m)
            while len(received) < cap:
                try:
                    frame = await asyncio.wait_for(ws.recv(), recv_timeout)
                except asyncio.TimeoutError:
                    break
                except Exception:
                    # Clean close or protocol end — stop draining, not an error.
                    break
                received.append(_frame_to_text(frame))
    except safety.SafetyBlock as e:
        return {"error": f"BLOCKED: {e}"}
    except Exception as e:  # connect/handshake/transport failure
        return {"error": f"WS ERROR: {type(e).__name__}: {e}"}

    rows, any_q = wrap_frames(received)
    return {
        "url": url,
        "identity_sent": bool(headers),
        "frames_sent": len(messages),
        "frames_received": len(rows),
        "capped": len(received) >= cap,
        "any_quarantined": any_q,
        "frames": rows,
    }
