"""Local test edge. Forward a test browser's signed cookie as an Access assertion on every request."""

from contextlib import contextmanager
import json
from http import HTTPStatus
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from urllib.parse import urlsplit


@contextmanager
def gateway(port, upstream, trace):
    trace_lock = Lock()

    class Gateway(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            size = int(self.headers.get("Content-Length", 0))
            if size > 16 * 1024:
                self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            headers = {
                k: v
                for k, v in self.headers.items()
                if k.lower()
                not in ("connection", "cookie", "host", "cf-access-jwt-assertion")
            }
            assertion = cookie.get("bz001_session")
            if assertion:
                headers["Cf-Access-Jwt-Assertion"] = assertion.value
            client = HTTPConnection("127.0.0.1", upstream, timeout=8)
            try:
                body = self.rfile.read(size) if size else None
                client.request(self.command, self.path, body, headers)
                r = client.getresponse()
                data = r.read()
                path = urlsplit(self.path).path
                if path.startswith("/api/v1/"):
                    record = [
                        self.command,
                        path[7:],
                        r.status,
                        json.loads(body) if body else None,
                        json.loads(data),
                    ]
                    with trace_lock, trace.open("a", encoding="utf8") as stream:
                        stream.write(json.dumps(record) + "\n")
                self.send_response_only(r.status)
                for k, v in r.getheaders():
                    if k.lower() not in (
                        "connection",
                        "transfer-encoding",
                        "content-length",
                    ):
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                client.close()

        do_GET = do_POST = do_HEAD = forward

    with ThreadingHTTPServer(("127.0.0.1", port), Gateway) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield
        finally:
            server.shutdown()
            thread.join()
