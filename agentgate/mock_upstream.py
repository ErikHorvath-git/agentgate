"""A stand-in for the model API: `/v1/messages` with SSE, and a record of what it received.

Tests and the demo point the gateway at this server and then look at `received`: that is
the proof of what would have reached the provider.
"""

from __future__ import annotations

import contextlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from mitmproxy.net import encoding

from . import sse, synthetic


class MockUpstream:
    def __init__(
        self, host: str = "127.0.0.1", port: int = 0, reply: str = "Hello from the mock upstream."
    ) -> None:
        self.received: list[dict[str, Any]] = []
        self.reply = reply
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "agentgate-mock"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(self, status: int, body: bytes, content_type: str) -> None:
                self.send_response(status)
                self.send_header("content-type", content_type)
                self.send_header("content-length", str(len(body)))
                self.send_header("request-id", f"req_mock_{len(owner.received)}")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/__received":
                    self._send(
                        200, json.dumps(owner.received, ensure_ascii=False).encode(), "application/json"
                    )
                else:
                    self._send(
                        404, synthetic.error_json("not_found_error", "mock upstream"), "application/json"
                    )

            def do_POST(self) -> None:  # noqa: N802
                raw = self.rfile.read(int(self.headers.get("content-length", "0")))
                content_encoding = self.headers.get("content-encoding", "") or "identity"
                with contextlib.suppress(ValueError):
                    decoded = encoding.decode(raw, content_encoding)
                    raw = decoded if isinstance(decoded, bytes) else raw
                path = self.path.split("?", 1)[0]
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = None
                owner.received.append(
                    {
                        "path": path,
                        "body": body,
                        "raw": raw.decode("utf-8", "replace"),
                        "content_encoding": self.headers.get("content-encoding", ""),
                    }
                )
                if path.endswith("/count_tokens"):
                    self._send(200, synthetic.count_tokens_json(len(raw)), "application/json")
                elif not path.endswith("/v1/messages") or not isinstance(body, dict):
                    self._send(
                        404, synthetic.error_json("not_found_error", "mock upstream"), "application/json"
                    )
                elif body.get("stream"):
                    self._send(
                        200,
                        _usage(synthetic_stream(str(body.get("model", "")), owner.reply), len(raw)),
                        "text/event-stream",
                    )
                else:
                    self._send(
                        200,
                        synthetic.message_json("mock", str(body.get("model", "")), owner.reply),
                        "application/json",
                    )

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])
        self.url = f"http://{host}:{self.port}"
        self._thread: threading.Thread | None = None

    def start(self) -> MockUpstream:
        self._thread = threading.Thread(target=self.server.serve_forever, name="mock-upstream", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def bodies(self, path_suffix: str = "/v1/messages") -> list[Any]:
        return [item["body"] for item in self.received if item["path"].endswith(path_suffix)]


def synthetic_stream(model: str, text: str) -> bytes:
    return synthetic.message_sse("mock", model, text)


def _usage(stream: bytes, request_bytes: int) -> bytes:
    """Gives the mock stream plausible token counts (so the UI has something to show)."""
    events = sse.parse(stream)
    out = []
    for item in events:
        if item.get("type") == "message_start":
            item["message"]["usage"]["input_tokens"] = max(1, request_bytes // 4)
        out.append(sse.event(str(item.get("type")), item))
    return b"".join(out)


def serve_forever(host: str, port: int, reply: str) -> None:
    mock = MockUpstream(host, port, reply)
    print(f"mock upstream on {mock.url}  (GET /__received shows what arrived)", flush=True)
    try:
        mock.server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        mock.server.server_close()
