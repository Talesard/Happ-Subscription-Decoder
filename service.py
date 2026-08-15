#!/usr/bin/env python3
"""Local Happ to v2rayN subscription HTTP service."""

from __future__ import annotations

import argparse
import base64
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from convert import convert_configs

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DEFAULT_CACHE_TTL = 3600


class SubCache:
    def __init__(self, ttl: int) -> None:
        self.ttl = max(0, ttl)
        self._lock = threading.Lock()
        self._body: bytes | None = None
        self._expires_at = 0.0
        self._error: str | None = None

    def get(self) -> tuple[bytes | None, str | None, bool]:
        """Return (body, error, hit)."""
        with self._lock:
            if self.ttl <= 0:
                return None, None, False
            if self._body is not None and time.monotonic() < self._expires_at:
                return self._body, None, True
            if (
                self._error is not None
                and self._body is None
                and time.monotonic() < self._expires_at
            ):
                # Don't cache errors long — only skip if somehow set; prefer miss
                return None, None, False
            return None, None, False

    def set_ok(self, body: bytes) -> None:
        with self._lock:
            self._body = body
            self._error = None
            self._expires_at = time.monotonic() + self.ttl if self.ttl > 0 else 0.0

    def clear(self) -> None:
        with self._lock:
            self._body = None
            self._error = None
            self._expires_at = 0.0


def build_subscription_body(subscription_url: str) -> bytes:
    configs = convert_configs(subscription_url)
    plain = "\n".join(configs) + "\n"
    return base64.b64encode(plain.encode("utf-8"))


def load_config(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Config must be a JSON object")
    return data


def make_handler(subscription_url: str, cache: SubCache) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        # Close after each response — v2rayN resets keep-alive sockets and
        # otherwise floods the console with ConnectionResetError.
        protocol_version = "HTTP/1.0"

        def log_message(self, fmt: str, *args) -> None:
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

        def _send(self, code: int, body: bytes, *, cache_status: str | None = None) -> None:
            self.close_connection = True
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache, max-age=0")
            self.send_header("Connection", "close")
            if cache_status:
                self.send_header("X-Cache", cache_status)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                pass

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path not in ("/", "/sub"):
                self._send(404, b"Not found\n")
                return

            cached, _, hit = cache.get()
            if hit and cached is not None:
                self._send(200, cached, cache_status="HIT")
                return

            try:
                body = build_subscription_body(subscription_url)
            except Exception as e:
                self._send(502, f"Error: {e}\n".encode("utf-8"))
                return

            cache.set_ok(body)
            self._send(200, body, cache_status="MISS")

    return Handler


class QuietThreadingHTTPServer(ThreadingHTTPServer):
    """Ignore client disconnects (common with v2rayN after a successful fetch)."""

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        exc = sys.exc_info()[1]
        if isinstance(
            exc,
            (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError),
        ):
            return
        super().handle_error(request, client_address)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Local Happ to v2rayN subscription service (http://127.0.0.1:8787/sub)",
    )
    p.add_argument("--url", help="Happ subscription URL (or happ://add/...)")
    p.add_argument(
        "--config",
        type=Path,
        help="JSON config with subscription_url, host, port, cache_ttl",
    )
    p.add_argument("--host", default=None, help=f"Bind host (default {DEFAULT_HOST})")
    p.add_argument("--port", type=int, default=None, help=f"Bind port (default {DEFAULT_PORT})")
    p.add_argument(
        "--cache-ttl",
        type=int,
        default=None,
        help=f"In-memory cache TTL seconds (default {DEFAULT_CACHE_TTL})",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cfg: dict = {}
    if args.config:
        cfg = load_config(args.config)

    subscription_url = args.url or cfg.get("subscription_url") or cfg.get("url")
    if not subscription_url or not isinstance(subscription_url, str):
        print(
            "Error: provide --url or --config with subscription_url",
            file=sys.stderr,
        )
        return 1

    host = args.host or cfg.get("host") or DEFAULT_HOST
    port = args.port if args.port is not None else int(cfg.get("port", DEFAULT_PORT))
    cache_ttl = (
        args.cache_ttl
        if args.cache_ttl is not None
        else int(cfg.get("cache_ttl", DEFAULT_CACHE_TTL))
    )

    cache = SubCache(cache_ttl)
    handler = make_handler(subscription_url.strip(), cache)
    server = QuietThreadingHTTPServer((host, port), handler)

    print(f"Serving v2rayN subscription at http://{host}:{port}/sub", flush=True)
    print(f"Source: {subscription_url.strip()}", flush=True)
    print(f"Cache TTL: {cache_ttl}s", flush=True)
    print("Add this URL in v2rayN -> Subscription settings, then Update subscription.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.", flush=True)
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
