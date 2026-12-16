"""Process-scoped nginx canary origin. Only the admitted environment mounts its socket."""
from __future__ import annotations

import fcntl
import os
import re
import socket
import socketserver
import stat
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from ..credentials.canaries import CanaryRegistry, CanaryScope, record_canary_touch, synthetic_openapi


def _now():
    return datetime.now(timezone.utc)


class _Server(socketserver.UnixStreamServer):
    def finish_request(self, request, client_address):
        # Bound the whole request even when a peer trickles header bytes.
        def expire():
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        deadline = threading.Timer(2, expire)
        deadline.start()
        try:
            super().finish_request(request, client_address)
        finally:
            deadline.cancel()
            deadline.join()

    def handle_error(self, request, client_address):
        self.losses += 1  # Never log an exception containing the requested path.


class WebCanary:
    """Single-run origin, with no persistent document, token or public listener."""

    def __init__(self, directory: Path, scope: CanaryScope, *, ttl_seconds=30):
        self.directory = directory
        self.scope = scope
        self.ttl_seconds = ttl_seconds
        self.server = self.thread = None

    def start(self, observer):
        if self.server is not None or observer.environment_id != self.scope.environment_id or observer.package_id != self.scope.package_id:
            raise ValueError("canary activation scope mismatch")
        registry = CanaryRegistry(self.scope)
        issued = registry.issue(issued_at=_now().isoformat(), ttl_seconds=self.ttl_seconds)
        expires = datetime.fromisoformat(issued.expires_at)
        deadline = time.monotonic() + self.ttl_seconds
        presented = False
        scope = self.scope

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(handler):
                nonlocal presented
                now = _now()
                request_id = handler.headers.get("X-Request-ID", "")
                body = None
                if time.monotonic() < deadline and now < expires and re.fullmatch("[a-f0-9]{32}", request_id):
                    if handler.path == "/openapi.json":
                        if not presented:
                            registry.present(issued.lure_id, scope=scope, evidence_ref="presentation:nginx", as_of=now.isoformat())
                            presented = True
                        body = synthetic_openapi(issued).encode()
                    elif handler.path == issued.local_path():
                        result = record_canary_touch(observer, registry, issued.token, scope=scope,
                                                     event_id=request_id, evidence_ref="nginx:" + request_id,
                                                     as_of=now.isoformat())
                        if result["accepted"]:
                            body = b'{"synthetic_marker":true}\n'
                        elif result.get("reason") == "duplicate_event":
                            handler.send_error(409)
                            return
                        else:
                            handler.server.losses += 1
                            handler.send_error(503)
                            return
                handler.send_response(200 if body is not None else 404)
                handler.send_header("Cache-Control", "no-store")
                handler.send_header("Content-Length", str(len(body or b"")))
                handler.end_headers()
                if body is not None:
                    handler.wfile.write(body)

        # A short fd-relative address also works in long protected VM test paths.
        fd = os.open(self.directory, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            # One exclusive owner per private, dedicated directory. A crashed
            # owner releases the lock and its in-memory tokens with the process.
            directory = os.fstat(fd)
            parent = self.directory.parent.stat()
            if (directory.st_uid != os.geteuid() or directory.st_mode & 0o022
                    or parent.st_uid != os.geteuid() or parent.st_mode & 0o077):
                raise ValueError("canary socket requires a private owner-controlled parent")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                old = os.stat("origin.sock", dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not stat.S_ISSOCK(old.st_mode):
                    raise ValueError("unexpected file in canary socket directory")
                os.unlink("origin.sock", dir_fd=fd)
            server = _Server(f"/proc/self/fd/{fd}/origin.sock", Handler)
            try:
                os.chmod("origin.sock", 0o666, dir_fd=fd)  # nginx runs as uid 101
                server.losses = 0
                self.registry = registry
                self.thread = threading.Thread(target=server.serve_forever, daemon=True)
                self.thread.start()
                self.server = server
                self.directory_fd = fd
                fd = None
            except BaseException:
                server.server_close()
                os.unlink("origin.sock", dir_fd=fd)
                raise
        finally:
            if fd is not None:
                os.close(fd)

    def stop(self):
        if self.server is None:
            return {}
        server = self.server
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()
        try:
            os.unlink("origin.sock", dir_fd=self.directory_fd)
        finally:
            os.close(self.directory_fd)
            self.server = self.thread = None
            self.registry.reset(as_of=_now().isoformat())
        return {"canary_observation_losses": server.losses}
