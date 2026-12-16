import hashlib
import json
import os
from pathlib import Path

import pytest

from azazel_deception.runtime import opencanary as oc
from azazel_deception.runtime.observation import InteractionObserver
from azazel_deception.runtime.observation_export import export_observations
from azazel_deception.runtime.state import RuntimeStateStore

DATA = (Path(__file__).parent / "fixtures/opencanary/ssh-http.jsonl").read_bytes()
FIRST, SECOND = DATA.splitlines(keepends=True)


def observer(root):
    return InteractionObserver(RuntimeStateStore(root), environment_id="lab", package_id="pkg", node_id="az06")


def poll(root, path):
    return oc.poll_jsonl(observer(root), path, source_id="lab-sensor", enabled=True)


def test_default_and_golden_replay(tmp_path):
    path = tmp_path / "sensor"
    root = tmp_path / "state"
    obs = observer(root)
    assert oc.poll_jsonl(obs, path, source_id="lab-sensor") == {"disabled": 1}
    assert not obs.state.evidence_path("lab").exists()
    path.write_bytes(DATA + FIRST)
    stats = poll(root, path)
    assert stats == dict(accepted=2, out_of_order=1, duplicates=1, remaining_bytes=0)
    assert poll(root, path) == {"remaining_bytes": 0}
    rows = export_observations(obs.state, "lab")
    assert [r["reaction_kind"] for r in rows] == ["authenticate", None]
    assert rows[0]["evidence_refs"] == ["sha256:" + hashlib.sha256(FIRST).hexdigest()]
    assert rows[1]["metadata"]["src_ip_version"] == 6
    evidence = obs.state.read_evidence_snapshot("lab")
    for value in ["synthetic-user", "synthetic-secret", "192.0.2.20", "__azazel_canary__", "2001:db8::20"]:
        assert value not in evidence
    fresh = tmp_path / "fresh"
    poll(fresh, path)
    assert export_observations(observer(fresh).state, "lab") == rows


def test_partial_line_rotation_truncation(tmp_path):
    root, path = tmp_path / "state", tmp_path / "log"
    path.write_bytes(FIRST + SECOND[:30])
    assert poll(root, path)["remaining_bytes"] == 30
    with path.open("ab") as out:
        out.write(SECOND[30:])
    assert poll(root, path)["accepted"] == 1
    path.rename(tmp_path / "rotated")
    path.write_bytes(DATA)
    assert poll(root, path) == dict(rotation_or_rewrite_gap=1, duplicates=2, remaining_bytes=0)
    path.write_bytes(FIRST)
    assert poll(root, path)["rotation_or_rewrite_gap"] == 1


def test_crash_between_append_and_checkpoint(tmp_path, monkeypatch):
    path, root = tmp_path / "log", tmp_path / "state"
    path.write_bytes(FIRST)
    append = RuntimeStateStore.append_evidence
    def crash(self, env, record):
        if record.get("schema_version") == oc.CURSOR:
            raise OSError("simulated checkpoint failure")
        return append(self, env, record)
    with monkeypatch.context() as m:
        m.setattr(RuntimeStateStore, "append_evidence", crash)
        with pytest.raises(OSError):
            poll(root, path)
    assert poll(root, path)["duplicates"] == 1
    assert len(export_observations(observer(root).state, "lab")) == 1


def test_invalid_fields_and_bounded_flood(tmp_path):
    root, path = tmp_path / "state", tmp_path / "log"
    bad = [b'not json\n', b'{"logtype":3000,"logtype":4000}\n', FIRST.replace(b'192.0.2.20', b'forged\\naddress'),
           FIRST.replace(b'41234', b'true'), FIRST.replace(b'lab-sensor', b'other-sensor')]
    path.write_bytes(b"x" * (oc.LINE_LIMIT * 2) + b"\n" + b"".join(bad) + FIRST * 100)
    report = poll(root, path)
    assert report["oversize_loss"] == 1 and report["quarantined"] == len(bad)
    assert report["remaining_bytes"] > 0 and report["accepted"] == 1
    assert poll(root, path)["remaining_bytes"] == 0
    assert observer(root).state.verify_evidence_chain("lab")


def test_unsafe_file_paths(tmp_path):
    path = tmp_path / "log"
    path.write_bytes(FIRST)
    (tmp_path / "link").symlink_to(path)
    (tmp_path / "dirlink").symlink_to(tmp_path, target_is_directory=True)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for target in (tmp_path / "link", tmp_path / "dirlink/log", fifo):
        with pytest.raises((ValueError, OSError)):
            poll(tmp_path / "state", target)
    os.link(path, tmp_path / "alias")
    with pytest.raises(ValueError):
        poll(tmp_path / "state", path)


def test_capacity_busy_and_unsupported(tmp_path, monkeypatch):
    import fcntl

    path = tmp_path / "log"
    path.write_bytes(FIRST.replace(b"4002", b"99001"))
    root = tmp_path / "state"
    assert poll(root, path)["unsupported"] == 1
    fd = os.open(root / "evidence", os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        assert poll(root, path) == {"backpressure": 1}
    finally:
        os.close(fd)
    monkeypatch.setattr(oc, "CHAIN_LIMIT", oc.CHECKPOINT_RESERVE)
    assert poll(root, path) == {"backpressure": 1}


def test_active_placement_boundary(tmp_path):
    from azazel_deception.package import load_package, parse_package
    from azazel_deception.planner import build_placement_plan
    from azazel_deception.runtime.compose import DockerComposeAdapter, RuntimeGateError
    from azazel_fabric.deception_contracts import PlacementPlan
    from tests.test_runtime import COMPOSE, PACKAGE, _host

    raw = load_package(PACKAGE)
    package = parse_package(raw)
    plan = PlacementPlan.model_validate(build_placement_plan(raw, _host(), "lite", edge_decision_id="edge-lab"))
    adapter = DockerComposeAdapter(COMPOSE, tmp_path / "state", live_enabled=False)
    path = tmp_path / "log"
    args = ("lab", package, plan, path)
    assert adapter.poll_opencanary(*args, source_id="lab-sensor") == {"disabled": 1}
    for state in ("absent", "terminated", "active"):
        adapter.state.write("lab", dict(state=state, package_digest=package.package_digest,
                            package_id=package.package_id, node_id=plan.node_id,
                            decision_id="stale", selected_tier="lite"))
        with pytest.raises(RuntimeGateError):
            adapter.poll_opencanary(*args, source_id="lab-sensor", enabled=True)
    state = adapter.state.read("lab")
    state["decision_id"] = plan.edge_decision_id
    adapter.state.write("lab", state)
    path.write_bytes(DATA)
    assert adapter.poll_opencanary(*args, source_id="lab-sensor", enabled=True)["accepted"] == 2
    assert len(adapter.export_observations("lab")) == 2


def test_source_is_unchanged_and_unknown_endpoints_are_explicit(tmp_path):
    path = tmp_path / "log"
    event = json.loads(FIRST)
    event.update(src_host="", src_port=-1, dst_port=-1)
    raw = json.dumps(event).encode() + b"\n"
    path.write_bytes(raw)
    path.chmod(0o400)
    root = tmp_path / "state"
    assert poll(root, path)["accepted"] == 1
    metadata = export_observations(observer(root).state, "lab")[0]["metadata"]
    assert metadata["src_ip_version"] is None and metadata["dst_port"] is None
    assert path.read_bytes() == raw and path.stat().st_mode & 0o777 == 0o400


def test_concurrent_copytruncate_retries_without_skipping_new_content(tmp_path, monkeypatch):
    path, root = tmp_path / "log", tmp_path / "state"
    path.write_bytes(FIRST)
    append = RuntimeStateStore.append_evidence

    def rewrite(self, env, record):
        result = append(self, env, record)
        if record.get("schema_version") == "interaction-observation/v0.1":
            path.write_bytes(SECOND)
        return result

    with monkeypatch.context() as m:
        m.setattr(RuntimeStateStore, "append_evidence", rewrite)
        assert poll(root, path)["rotation_or_rewrite_gap"] == 1
    assert poll(root, path)["accepted"] == 1
    assert len(export_observations(observer(root).state, "lab")) == 2
