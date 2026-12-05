"""The operator UI: a small FastAPI app that serves one page and a JSON API.

It is meant for one person on this machine. The server binds to a loopback address, checks
the Host header (DNS rebinding), and a state-changing call must come from this page: it
needs a same-origin Origin and a custom header, which a foreign web page cannot send
without a CORS permission this server never gives.
"""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from ..store import AWAITING, Store

PAGE = Path(__file__).with_name("index.html")
LOOPBACK = ("127.0.0.1", "localhost", "[::1]")


def create_app(store: Store, port: int) -> FastAPI:
    app = FastAPI(title="agentgate", docs_url=None, redoc_url=None, openapi_url=None)
    hosts = {f"{name}:{port}" for name in LOOPBACK} | (set(LOOPBACK) if port == 80 else set())
    # the page's own inline script and style are the only ones the browser may run
    html = PAGE.read_text(encoding="utf-8")

    def source(tag: str) -> str:
        blocks = re.findall(rf"<{tag}>(.*?)</{tag}>", html, re.S)
        return " ".join(
            "'sha256-" + base64.b64encode(hashlib.sha256(block.encode()).digest()).decode() + "'"
            for block in blocks
        )

    csp = f"default-src 'none'; connect-src 'self'; style-src {source('style')}; script-src {source('script')}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        if request.headers.get("host", "") not in hosts:
            return JSONResponse({"error": "unexpected Host header"}, status_code=403)
        if request.method not in ("GET", "HEAD"):
            origin = request.headers.get("origin")
            if request.headers.get("x-agentgate-ui") != "1" or (
                origin is not None and urlsplit(origin).netloc not in hosts
            ):
                return JSONResponse(
                    {"error": "state-changing calls must come from the agentgate page"}, status_code=403
                )
        response = await call_next(request)
        response.headers["cache-control"] = "no-store"
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["content-security-policy"] = csp
        return response

    @app.get("/", response_class=HTMLResponse)
    async def page() -> str:
        return html

    @app.get("/api/status")
    async def status() -> dict[str, Any]:
        return dict(store.status)

    @app.get("/api/requests")
    async def requests(limit: int = 200) -> dict[str, Any]:
        return {"requests": store.listing()[: max(1, min(limit, 500))], "status": dict(store.status)}

    @app.get("/api/requests/{record_id}")
    async def detail(record_id: str) -> dict[str, Any]:
        record = store.get(record_id)
        if record is None:
            raise HTTPException(404, "no such request")
        return record.detail()

    async def decide(record_id: str, outcome: str) -> dict[str, Any]:
        record = store.get(record_id)
        if record is None:
            raise HTTPException(404, "no such request")
        if record.state != AWAITING or not store.resolve(record_id, outcome):
            raise HTTPException(409, f"request is {record.state}, not waiting for approval")
        return {"id": record_id, "outcome": outcome}

    @app.post("/api/requests/{record_id}/approve")
    async def approve(record_id: str) -> dict[str, Any]:
        return await decide(record_id, "approved")

    @app.post("/api/requests/{record_id}/deny")
    async def deny(record_id: str) -> dict[str, Any]:
        return await decide(record_id, "denied")

    return app
