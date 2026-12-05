#!/usr/bin/env python3
"""Loopback-only demo login portal with a small lockout/rate-limit policy."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs


DEMO_USER = "student"
DEMO_PASSWORD = "correct-horse"
SALT = b"local-auth-lab-demo-only"
PASSWORD_HASH = hashlib.pbkdf2_hmac("sha256", DEMO_PASSWORD.encode(), SALT, 120_000)
WINDOW_SECONDS = 60
MAX_FAILURES = 5

_lock = threading.Lock()
_failures: dict[tuple[str, str], deque[float]] = defaultdict(deque)


def password_matches(candidate: str) -> bool:
    candidate_hash = hashlib.pbkdf2_hmac("sha256", candidate.encode(), SALT, 120_000)
    return hmac.compare_digest(candidate_hash, PASSWORD_HASH)


class Handler(BaseHTTPRequestHandler):
    server_version = "LocalAuthLab/1.0"

    def respond(self, status: int, body: str, *, extra_headers: dict[str, str] | None = None) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        if self.path != "/login":
            self.respond(404, "<h1>Not found</h1>")
            return
        self.respond(200, """<!doctype html>
<html lang="en"><meta charset="utf-8"><title>Local Auth Lab</title>
<h1>Local Auth Lab</h1>
<p>Demo account: <code>student</code>. Use the sample wordlist for the exercise.</p>
<form method="post" action="/login">
  <label>Username <input name="username" autocomplete="username"></label>
  <label>Password <input type="password" name="password" autocomplete="current-password"></label>
  <button type="submit">Sign in</button>
</form></html>""")

    def do_POST(self) -> None:
        if self.path != "/login":
            self.respond(404, "<h1>Not found</h1>")
            return
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > 8192:
            self.respond(413, "<h1>Request too large</h1>")
            return
        fields = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"))
        user = fields.get("username", [""])[0][:128]
        password = fields.get("password", [""])[0][:256]
        key = (self.client_address[0], user)
        now = time.monotonic()
        with _lock:
            attempts = _failures[key]
            while attempts and now - attempts[0] >= WINDOW_SECONDS:
                attempts.popleft()
            if len(attempts) >= MAX_FAILURES:
                self.respond(429, "<h1>Too many attempts</h1><p>Try again later.</p>",
                             extra_headers={"Retry-After": str(WINDOW_SECONDS)})
                return

            ok = user == DEMO_USER and password_matches(password)
            if ok:
                attempts.clear()
            else:
                attempts.append(now)

        if ok:
            self.respond(200, "<h1>Welcome back, student</h1><a href='/login'>Log out</a>",
                         extra_headers={"Set-Cookie": "demo-session=local-only; HttpOnly; SameSite=Strict; Path=/"})
        else:
            self.respond(401, "<h1>Invalid username or password</h1><a href='/login'>Try again</a>")

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"[{self.log_date_time_string()}] {self.address_string()} {fmt % args}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the loopback-only Local Auth Lab portal")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"Local demo portal: http://127.0.0.1:{args.port}/login")
    print(f"Synthetic account: {DEMO_USER} / {DEMO_PASSWORD}")
    print("Bound to 127.0.0.1 only. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping demo portal…")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
