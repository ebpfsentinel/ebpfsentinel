"""Minimal HTTP forward proxy for the egress policy tests.

Answers absolute-form GET requests (`GET http://host:port/path`), the way a
client configured with an HTTP proxy sends them, and resolves the target host
from its own table, never from the system resolver. A host the table does not
name is answered 502, so a feed whose name only this proxy knows loads only if
the agent really went through it. Every request line is appended to the log
before it is answered.

Usage: egress-forward-proxy.py <bind-ip> <port> <log-file> <name=ip>...
"""

import http.server
import sys
import urllib.parse
import urllib.request


def main() -> None:
    bind, port, log = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    routes = dict(arg.split("=", 1) for arg in sys.argv[4:])
    # No proxy of its own, whatever the environment says.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the name http.server calls
            with open(log, "a", encoding="utf-8") as out:
                out.write(f"{self.command} {self.path}\n")
            target = urllib.parse.urlsplit(self.path)
            address = routes.get(target.hostname or "")
            if target.scheme != "http" or address is None:
                self.send_error(502, "unknown upstream")
                return
            upstream = f"http://{address}:{target.port or 80}{target.path or '/'}"
            try:
                with opener.open(upstream, timeout=5) as answer:
                    body = answer.read()
                    status = answer.status
            except Exception:  # noqa: BLE001 - any upstream failure is a 502
                self.send_error(502, "upstream failed")
                return
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            return

    http.server.ThreadingHTTPServer((bind, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
