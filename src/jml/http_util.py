"""Small HTTP adapter shared by the event-hook and SCIM examples.

The default logger on ``BaseHTTPRequestHandler`` writes the request line to
stderr. It is disabled so an ``Authorization`` value cannot land there.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1_000_000


def make_server(app, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch()

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch()

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch()

        def do_PATCH(self) -> None:  # noqa: N802
            self._dispatch()

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch()

        def log_message(self, format: str, *args) -> None:  # noqa: A003
            return None

        def _dispatch(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > MAX_BODY:
                self._send(413, [], b"")
                return
            body = self.rfile.read(length) if length else b""
            status, header_pairs, payload = app.handle(self.command, self.path, self.headers, body)
            self._send(status, header_pairs, payload)

        def _send(self, status: int, header_pairs: list[tuple[str, str]], payload: bytes) -> None:
            self.send_response(status)
            for name, value in header_pairs:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-JML-Reference", "developer-org-demo")
            self.end_headers()
            self.wfile.write(payload)

    return ThreadingHTTPServer((host, port), Handler)


def serve(app, host: str, port: int) -> None:
    server = make_server(app, host, port)
    print(f"listening on http://{host}:{port} (developer-org demo)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
