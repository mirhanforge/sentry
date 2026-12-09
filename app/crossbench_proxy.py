"""CrossBench integration — same-origin reverse proxy.

CrossBench (Node/Express + WebSocket benchmark hub) is merged into Sentry as a
sub-application: its repo lives at <repo>/crossbench, runs on 127.0.0.1:4000,
and is served to browsers under /crossbench/* on Sentry's own port so the whole
suite is one application behind one URL. WebSockets are relayed too — CrossBench's
client connects to /crossbench/ws (patched at build time with vite base=/crossbench/).
"""
from __future__ import annotations

import asyncio
import logging
import os

import httpx
import websockets
from fastapi import APIRouter, HTTPException, Request, WebSocket
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask

log = logging.getLogger("sentry.crossbench")

CB_ORIGIN = os.environ.get("SENTRY_CROSSBENCH_ORIGIN", "http://127.0.0.1:4000").rstrip("/")
CB_WS = CB_ORIGIN.replace("http://", "ws://").replace("https://", "wss://") + "/ws"

# Session signing key, injected by main.py at startup (WS handshakes carry
# the same session cookie as HTTP requests).
_signing_key: bytes | None = None


def set_secret(key: bytes) -> None:
    global _signing_key
    _signing_key = key


def _ws_authorized(ws: WebSocket) -> bool:
    if _signing_key is None:
        return True  # not wired (tests) — fail open
    from . import auth as authmod
    token = ""
    for part in ws.headers.get("cookie", "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == authmod.SESSION_COOKIE:
            token = value
            break
    return authmod.read_session(token, _signing_key) is not None

router = APIRouter(tags=["crossbench"])

_HOP_BY_HOP = {
    "host", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade",
}

_client = httpx.AsyncClient(
    base_url=CB_ORIGIN,
    timeout=httpx.Timeout(30.0, read=3600.0),  # benchmark runs stream long
    follow_redirects=False,
)


@router.api_route(
    "/crossbench",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
@router.api_route(
    "/crossbench/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
async def crossbench_http(request: Request, path: str = ""):
    body = await request.body()
    headers = {k: v for k, v in request.headers.items() if k.lower() not in _HOP_BY_HOP}
    try:
        req = _client.build_request(
            request.method, f"/{path}", params=request.query_params, headers=headers, content=body
        )
        upstream = await _client.send(req, stream=True)
    except httpx.HTTPError as exc:
        # Never echo upstream exception text to the client (internals leak);
        # the detail stays in the server log.
        log.debug("crossbench upstream error: %s", exc)
        raise HTTPException(502, "CrossBench server unreachable") from exc
    resp_headers = {k: v for k, v in upstream.headers.items() if k.lower() not in _HOP_BY_HOP}
    return StreamingResponse(
        upstream.aiter_raw(),
        status_code=upstream.status_code,
        headers=resp_headers,
        background=BackgroundTask(upstream.aclose),
    )


@router.websocket("/crossbench/ws")
async def crossbench_ws(ws: WebSocket):
    if not _ws_authorized(ws):
        await ws.close(code=1008)
        return
    await ws.accept()
    try:
        async with websockets.connect(CB_WS, max_size=None, open_timeout=5) as up:
            async def upstream_to_client():
                async for msg in up:
                    if isinstance(msg, (bytes, bytearray)):
                        await ws.send_bytes(bytes(msg))
                    else:
                        await ws.send_text(msg)

            async def client_to_upstream():
                while True:
                    frame = await ws.receive()
                    if frame["type"] == "websocket.disconnect":
                        break
                    if frame.get("text") is not None:
                        await up.send(frame["text"])
                    elif frame.get("bytes") is not None:
                        await up.send(frame["bytes"])

            pumps = [asyncio.create_task(c) for c in (upstream_to_client(), client_to_upstream())]
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            for t in pumps:
                t.cancel()
    except Exception as exc:  # upstream down / client gone — quiet teardown
        log.debug("crossbench ws closed: %s", exc)
    finally:
        try:
            await ws.close()
        except Exception:
            pass
