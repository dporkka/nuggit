"""Disposable, bounded, loopback-only S3 fault fixture; never use on live data."""
import http.client
import http.server
import pathlib
import socket
import sys
import threading
import urllib.parse

upstream = urllib.parse.urlsplit(sys.argv[1])
assert upstream.scheme == "http" and upstream.hostname == "127.0.0.1"
assert upstream.port and upstream.path in ("", "/") and not upstream.query
assert not upstream.username and not upstream.password and not upstream.fragment
root = pathlib.Path(sys.argv[2])
lock = threading.Lock()
LIMIT = 32 * 1024 * 1024

class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def forward(self):
        assert self.path.startswith("/nuggit-p0-test")
        assert not self.headers.get("Transfer-Encoding"), "unexpected chunked transport"
        length = int(self.headers.get("Content-Length", "0"))
        assert 0 <= length <= LIMIT
        body = self.rfile.read(length)
        assert len(body) == length
        conn = http.client.HTTPConnection("127.0.0.1", upstream.port, timeout=15)
        try:
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in ("connection", "proxy-connection", "expect")}
            conn.request(self.command, self.path, body=body, headers=headers)
            response = conn.getresponse()
            payload = response.read(LIMIT + 1)
            assert len(payload) <= LIMIT
            with lock:
                drop = (self.command == "PUT" and urllib.parse.urlsplit(self.path).path.endswith("/manifest.pb")
                        and self.headers.get("If-Match") is not None
                        and 200 <= response.status < 300 and (root / "arm").exists())
                if drop:
                    (root / "arm").unlink()
                    (root / "dropped").write_text(str(response.status))
            if drop:
                # Backend acknowledged the write; client sees no HTTP response bytes.
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                self.connection.close()
                return
            self.send_response_only(response.status, response.reason)
            for k, v in response.getheaders():
                if k.lower() not in ("connection", "transfer-encoding", "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", response.getheader("Content-Length", "0")
                             if self.command == "HEAD" else str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
            self.close_connection = True
        finally:
            conn.close()
    do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = forward

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
(root / "endpoint").write_text(f"http://127.0.0.1:{server.server_address[1]}")
server.serve_forever()
