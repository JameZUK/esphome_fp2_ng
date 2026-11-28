#!/usr/bin/env python3
"""Serve one file over HTTP, once, to one client IP, then exit.

Used to hand a private file (such as the fctry partition from a flash backup)
to the FP2 over the LAN without leaving a general file server running. See
"Restoring factory data" in FLASHING.md.

usage: serve_once.py BIND_IP PORT CLIENT_IP URL_PATH FILE TIMEOUT_S

Only CLIENT_IP requesting URL_PATH gets the file; everything else gets 404.
Exits 0 after one complete transfer, or 2 if TIMEOUT_S passes first.

Example:
    python3 scripts/serve_once.py 192.168.1.10 8000 192.168.1.50 /fctry.bin fctry.bin 1800
"""

import http.server
import sys
import threading
import time

if len(sys.argv) != 7:
    sys.exit(__doc__)

bind_ip, port, allowed, url_path, path, timeout = sys.argv[1:7]
port, timeout = int(port), int(timeout)
data = open(path, "rb").read()
done = threading.Event()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        client = self.client_address[0]
        if client != allowed or self.path != url_path:
            print(f"refused {client} {self.path[:40]!r}", flush=True)
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(data)
            self.wfile.flush()
        except OSError as e:
            print(f"send to {client} failed: {e}", flush=True)
            return
        print(f"sent {len(data)} bytes to {client}", flush=True)
        done.set()

    def log_message(self, *args):
        pass


srv = http.server.HTTPServer((bind_ip, port), Handler)
srv.timeout = 1
print(f"listening on {bind_ip}:{port} for {allowed}, {timeout}s", flush=True)
deadline = time.time() + timeout
while not done.is_set() and time.time() < deadline:
    srv.handle_request()
srv.server_close()
print("done" if done.is_set() else "timeout, nothing sent", flush=True)
sys.exit(0 if done.is_set() else 2)
