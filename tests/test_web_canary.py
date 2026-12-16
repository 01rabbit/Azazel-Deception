"""Exercise the private HTTP origin independently of Docker and network privileges."""
import http.client
import json
import socket
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from azazel_deception.credentials.canaries import CanaryScope
from azazel_deception.runtime.web_canary import WebCanary


class Observer:
    environment_id = "lab"
    package_id = "test-package"

    def __init__(self):
        self.events = []

    def record(self, **event):
        self.events.append(event)
        return SimpleNamespace(observation_id=str(len(self.events)))


def get(directory, path, request_id):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(str(directory / "origin.sock"))
        sock.sendall(f"GET {path} HTTP/1.0\r\nX-Request-ID: {request_id:032x}\r\n\r\n".encode())
        with http.client.HTTPResponse(sock) as response:
            response.begin()
            return response.status, response.read()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux Docker origin binds through /proc/self/fd")
def test_retry_distinct_requests_and_restart(tmp_path: Path):
    scope = CanaryScope("test-package", "a" * 64, "lab", "boot", "session", "http")
    observer = Observer()
    canary = WebCanary(tmp_path, scope)
    # Simulate the socket inode left by a dead owner.
    with socket.socket(socket.AF_UNIX) as stale:
        stale.bind(str(tmp_path / "origin.sock"))
    canary.start(observer)
    try:
        with pytest.raises(BlockingIOError):
            WebCanary(tmp_path, scope).start(observer)
        _, body = get(tmp_path, "/openapi.json", 1)
        path, = json.loads(body)["paths"]
        assert get(tmp_path, path, 2)[0] == 200
        assert get(tmp_path, path, 2)[0] == 409
        assert get(tmp_path, path, 3)[0] == 200
        assert len(observer.events) == 2
        assert path.split("/")[-1] not in str(observer.events)
    finally:
        canary.stop()
    canary.start(observer)
    try:
        assert get(tmp_path, path, 4)[0] == 404
    finally:
        canary.stop()
