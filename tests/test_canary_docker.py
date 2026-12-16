"""Opt-in actual nginx canary plumbing; fixture admission is NOT production trust.

Prestage the pinned reference image before setting AZAZEL_DECEPTION_DOCKER_TESTS=1.
No pulls, host ports, external requests, production keys or product changes.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest
import yaml

from azazel_fabric.deception_integrity import canonical_package_signing_bytes
from azazel_deception.credentials.canaries import CanaryScope
from azazel_deception.runtime.web_canary import WebCanary
from azazel_deception.package import load_package, parse_package
from azazel_deception.planner import build_placement_plan
from azazel_deception.runtime.compose import DockerComposeAdapter
from azazel_deception.runtime.observation_export import export_observations
from azazel_deception.runtime.transport import HmacDecisionAuthenticator, sign_decision
from tests.test_runtime import _decision, _host, _termination
from tests._canary_strict_offline import (
    strict_mode_requested, strict_preflight, native_service_platform, verify_native_container,
)

if strict_mode_requested():
    # The legacy integration module probes Docker at import when opted in.
    # Strict collection must wait for VM/material/local-context guards first.
    COMPOSE = Path("runtime/compose/reference-linux.compose.yaml")
    PACKAGE = Path("examples/packages/municipal-linux-v1/package.yaml")
else:
    from tests.test_docker_integration import (
        COMPOSE, PACKAGE, _docker_available, _inspect, _project_containers, _single_container_id,
    )

pytestmark = pytest.mark.skipif(
    os.environ.get("AZAZEL_DECEPTION_DOCKER_TESTS") != "1"
    or (not strict_mode_requested() and not _docker_available()),
    reason="requires explicit Docker opt-in and a reachable daemon",
)
PACKAGE_SHA256 = "baca710857669a1901afaf18f32c44f7b0d18a913c11dad6030a40aa8785de53"
IMAGE = "ghcr.io/01rabbit/azazel-deception-reference-web@sha256:c187c4ce32a244a45848bceee7ce9aa5c0146bd42e5dc0e03844e56083e2a043"


def _require(condition, message):
    # Do not let assertion introspection dump a token-bearing HTTP document.
    if not condition:
        pytest.fail(message, pytrace=False)


def _run(*args, input=None, timeout=15):
    return subprocess.run(["docker", *args], input=input, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout, check=False)


if strict_mode_requested():
    # Same finite readbacks as the legacy harness, without its import-time
    # daemon probe. These only run after strict_preflight verifies local context.
    def _project_containers(adapter, environment):
        result = _run("ps", "-a", "--filter", "label=com.docker.compose.project=" + adapter._project_name(environment),
                      "--format", "{{json .}}")
        _require(result.returncode == 0, "actual project readback unavailable")
        return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]

    def _single_container_id(adapter, environment):
        containers = _project_containers(adapter, environment)
        _require(len(containers) == 1, "expected exactly one actual lab container")
        return containers[0]["ID"]

    def _inspect(container):
        result = _run("inspect", container)
        _require(result.returncode == 0, "actual container inspection unavailable")
        return json.loads(result.stdout)[0]


def _fixture_pin(package):
    """Exact checked-in fixture bytes only; NOT GitHub/SBOM authentication."""
    return (package.package_digest == "sha256:" + PACKAGE_SHA256
            and hashlib.sha256(canonical_package_signing_bytes(package)).hexdigest() == PACKAGE_SHA256
            and package.components[0].image.image == IMAGE)


def _http(container, path):
    # Secret path goes over stdin, never into host argv, exception or report.
    result = _run("exec", "-i", "-e", "http_proxy=", "-e", "HTTP_PROXY=",
                  "-e", "https_proxy=", "-e", "HTTPS_PROXY=", "-e", "ALL_PROXY=",
                  "-e", "all_proxy=", container, "sh", "-c",
                  'IFS= read -r path; exec wget -S -O - "http://127.0.0.1:8080$path"',
                  input=(path + "\n").encode())
    statuses = re.findall(rb"HTTP/1\.[01] ([0-9]{3})", result.stderr)
    return int(statuses[-1]) if statuses else None, result.stdout


def _networks(project):
    result = _run("network", "ls", "--filter", f"label=com.docker.compose.project={project}", "-q")
    _require(result.returncode == 0, "network teardown readback unavailable")
    return result.stdout.split()


def _create_canary_directories(private):
    private.mkdir(mode=0o700)
    web = private / "web"
    web.mkdir(mode=0o755)
    web.chmod(0o755)  # mkdir's mode is filtered by the caller's restrictive umask
    markers = web / "__azazel_canary__"
    markers.mkdir(mode=0o755)
    markers.chmod(0o755)  # UID101 must traverse both mounted synthetic directories
    return web, markers


class CanaryCleanupError(RuntimeError):
    def __init__(self, original_error, errors):
        self.original_error = original_error
        self.cleanup_errors = tuple(errors)
        super().__init__("canary cleanup incomplete; original=" +
                         (type(original_error).__name__ if original_error else "none") +
                         "; steps=" + ",".join(step for step, _ in errors))


def _cleanup_canary(adapter, environment, project, compose, marker, document, original_error):
    errors = []
    def attempt(step, operation):
        try:
            operation()
        except BaseException as exc:
            errors.append((step, exc))
    def down():
        result = _run("compose", "-f", str(compose), "-p", project, "down", "--remove-orphans", timeout=60)
        _require(result.returncode == 0, "lab compose teardown failed")
    attempt("compose-down", down)
    attempt("container-absence", lambda: _require(_project_containers(adapter, environment) == [],
                                                 "lab container remains or readback unavailable"))
    attempt("network-absence", lambda: _require(_networks(project) == [],
                                               "lab network remains or readback unavailable"))
    # Each secret artifact has its own cleanup attempt, even after teardown or
    # the other unlink fails. Preserve errors without echoing secret filenames.
    if marker is not None:
        attempt("marker-removal", lambda: marker.unlink(missing_ok=True))
    attempt("document-removal", lambda: document.unlink(missing_ok=True))
    if errors:
        raise CanaryCleanupError(original_error, errors) from original_error


def _exercise_web_canary(tmp_path, *, write_failure=False):
    raw = load_package(PACKAGE)
    package = parse_package(raw)
    strict = strict_mode_requested()
    if strict:
        package_verifier, sbom_verifier, planning_host, measured = strict_preflight(package, tmp_path)
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        _require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot), "actual kernel boot UUID unavailable")
        boot = "kernel-boot-" + boot
    else:
        _require(_fixture_pin(package), "checked-in lab package fixture changed; review required")
        package_verifier = sbom_verifier = _fixture_pin
        planning_host, measured, boot = _host(), None, "fixture-boot"
    image = _run("image", "inspect", IMAGE)
    _require(image.returncode == 0, "pinned reference image must be prestaged; this test never pulls")
    arch = json.loads(image.stdout)[0]["Architecture"]
    controller = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())
    daemon = _run("version", "--format", "{{.Server.Os}}/{{.Server.Arch}}")
    _require(daemon.returncode == 0 and daemon.stdout.decode().strip() == "linux/" + arch
             and controller == arch, "native controller/daemon/image mismatch")
    planning_host["architecture"] = arch
    if strict:
        local_image = json.loads(image.stdout)[0]
        _require(local_image.get("Os") == "linux" and local_image.get("Architecture") == measured["daemon_platform"],
                 "prestaged image platform differs from measured local daemon")
        measured["image_platform"] = local_image["Architecture"]
    environment = "canary-lab-" + uuid.uuid4().hex[:10]
    decision_id = "fixture-" + uuid.uuid4().hex
    key = os.urandom(32)  # per-run synthetic lab signer, no real Edge authority
    plan = build_placement_plan(raw, planning_host, "lite", edge_decision_id=decision_id)
    scope = CanaryScope(package.package_id, package.package_digest.removeprefix("sha256:"), environment, boot,
                        decision_id, "intranet-web-http")
    marker_body = b'{"synthetic_marker":true}\n'
    private = tmp_path / "private"
    web, _ = _create_canary_directories(private)
    canary = WebCanary(web, scope)
    config = private / "nginx.conf"
    template = Path("runtime/compose/nginx-canary.conf").read_text()
    config.write_text(template)
    config.chmod(0o644)
    composed = yaml.safe_load(COMPOSE.read_text())
    service = composed["services"]["intranet-web"]
    service["pull_policy"] = "never"
    if strict:
        service["platform"] = native_service_platform(measured["daemon_platform"])
    service["volumes"] = [
        {"type": "bind", "source": str(web), "target": "/usr/share/nginx/html", "read_only": True},
        {"type": "bind", "source": str(config), "target": "/etc/nginx/nginx.conf", "read_only": True},
    ]
    compose = private / "canary.compose.yaml"
    compose.write_text(yaml.safe_dump(composed))
    adapter = DockerComposeAdapter(
        compose, tmp_path / "state", live_enabled=True,
        package_verifier=package_verifier, sbom_verifier=sbom_verifier,
        decision_authenticator=HmacDecisionAuthenticator(key),
        require_authenticated_decisions=True, require_sbom_verification=True, web_canary=canary,
    )
    project = adapter._project_name(environment)
    try:
        signed = sign_decision(_decision(raw, plan, decision_id=decision_id), key)
        activation = adapter.activate_environment(environment, raw, plan, signed)
        _require(activation["status"] == "active", "lab activation did not complete")
        container = _single_container_id(adapter, environment)
        inspected = _inspect(container)
        _require(inspected["Image"] == json.loads(image.stdout)[0]["Id"], "running image differs from pin")
        if strict:
            actual_image = _run("image", "inspect", inspected["Image"])
            _require(actual_image.returncode == 0, "actual container image readback unavailable")
            measured.update(verify_native_container(measured["daemon_platform"], local_image,
                                                    inspected, json.loads(actual_image.stdout)[0]))
        host = inspected["HostConfig"]
        _require(inspected["State"]["Running"] is True, "container is not running")
        _require(host["ReadonlyRootfs"] and not host["Privileged"] and host["CapDrop"] == ["ALL"]
                 and not host.get("CapAdd") and "no-new-privileges:true" in host["SecurityOpt"],
                 "actual container hardening readback differs")
        _require(not host.get("PortBindings") and host["NetworkMode"] != "host"
                 and all(value is None for value in inspected["NetworkSettings"]["Ports"].values()),
                 "unexpected published port or host networking")
        _require(host["Memory"] == 256 * 1024 * 1024 and host["NanoCpus"] == 500_000_000
                 and host["PidsLimit"] == 128 and inspected["Config"]["User"] == "101:101",
                 "actual resource/user readback differs")
        networks = inspected["NetworkSettings"]["Networks"]
        _require(set(networks) == {project + "_decoy_internal"}, "unexpected network attachment")
        network = _run("network", "inspect", project + "_decoy_internal")
        _require(network.returncode == 0 and json.loads(network.stdout)[0]["Internal"] is True,
                 "actual network is not internal")
        mounts = {item["Destination"]: item for item in inspected["Mounts"]}
        _require(all(mounts[path]["RW"] is False for path in ("/usr/share/nginx/html", "/etc/nginx/nginx.conf")),
                 "canary/config mount became writable")
        deadline = time.monotonic() + 10
        while True:
            status, body = _http(container, "/openapi.json")
            if status == 200:
                break
            _require(time.monotonic() < deadline, "actual nginx readiness timed out")
            time.sleep(.1)
        path, = json.loads(body)["paths"]
        _require(_http(container, "/")[0] == 404, "unexpected entry response")
        _require(not export_observations(adapter.state, environment), "unexpected touch before marker request")
        status, body = _http(container, path)
        if write_failure:
            _require(status == 503, "evidence loss must refuse the marker response")
        else:
            _require(status == 200 and body == marker_body, "actual HTTP marker status/body differs")
            _require(_http(container, path) == (200, marker_body), "second actual touch failed")
        observations = export_observations(adapter.state, environment)
        _require(len(observations) == (0 if write_failure else 2), "unexpected canonical export count")
        _require(path.split("/")[-1] not in adapter.state.read_evidence_snapshot(environment), "token leaked into evidence")
        if not write_failure:
            time.sleep(canary.ttl_seconds)
            _require(_http(container, path)[0] == 404, "expired marker remains HTTP-readable")
        logs = _run("logs", container)
        _require(logs.returncode == 0 and path.encode() not in logs.stdout + logs.stderr,
                 "token leaked into actual container logs")
        term = _termination(decision_id + "-termination")
        term["environment_id"] = environment
        adapter.terminate_environment(environment, sign_decision(term, key))
        _require(_project_containers(adapter, environment) == [] and _networks(project) == [],
                 "terminated container/network remains")
        adapter.reset_environment(environment)
        _require(not (web / "origin.sock").exists(), "origin remains after reset")
        _require(adapter.verify_evidence(environment) and export_observations(adapter.state, environment) == observations,
                 "reset failed to preserve canonical evidence")
        _require(adapter.collect_status(environment)["state"] == "absent", "runtime state remains after reset")
        if write_failure:
            terminal = adapter.state.read_evidence_snapshot(environment)
            _require('"canary_observation_losses": 1' in terminal or
                     '"canary_observation_losses":1' in terminal, "expected one recorded loss")
            return
        (tmp_path / "web-observations.json").write_text(json.dumps({
            "environment_id": environment, "architecture": arch, "package_digest": package.package_digest,
            "token_sha256": hashlib.sha256(path.rsplit("/", 1)[1].encode()).hexdigest(),
            "before_marker": [], "after_reset": observations,
        }, sort_keys=True))
        # Safe, explicit scope report; no token/document/path/log is serialized.
        (tmp_path / "canary-result.json").write_text(json.dumps({
            "production_admission": False,
            "admission": "genuine_offline_package_and_SPDX_with_synthetic_HMAC" if strict else "exact_fixture_pin_and_synthetic_HMAC",
            "strict_offline": strict, "package_authentication_verified": strict, "sbom_platform_authentication_verified": strict,
            "edge_decision_authority": "synthetic_lab_HMAC_only", "genuine_edge_approval": False,
            "protected_host_isolation_verified": False, "measured_host": measured,
            "scope": "local_container_static_canary_plumbing_only", "hardware_acceptance": False,
            "presentation_http": 200, "touch_http": 200, "expiry_http": 404,
            "observations": len(observations), "teardown_readback": True,
        }, sort_keys=True))
    finally:
        try:
            _cleanup_canary(adapter, environment, project, compose, None, web / "openapi.json", sys.exc_info()[1])
        finally:
            canary.stop()


def test_real_nginx_canary_presentation_expiry_and_reset(tmp_path):
    _exercise_web_canary(tmp_path)


def test_canary_evidence_failure_still_removes_actual_container_and_network(tmp_path, monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError("injected evidence append failure")

    monkeypatch.setattr("azazel_deception.runtime.observation.InteractionObserver.record", unavailable)
    _exercise_web_canary(tmp_path, write_failure=True)
    _require(not (tmp_path / "canary-result.json").exists(), "failed run wrote a successful result")
    _require(not (tmp_path / "private/web/openapi.json").exists(), "failed run retained secret document")
    _require(not list((tmp_path / "private/web/__azazel_canary__").iterdir()), "failed run retained marker")
