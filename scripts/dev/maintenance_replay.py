"""Replay the fixed stage-2 capture through the Edge client to a disposable Knowledge API."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path

from azazel_fabric.deception_contracts import InteractionObservation

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(os.environ.get("AZ06_INTEROP_ROOT", ROOT.parent)).resolve()
sys.path.insert(0, str(WORK / "Azazel-Edge/py"))
from azazel_edge.deception_effectiveness_client import EffectivenessAdvisoryReader, KnowledgeAuthConfig, KnowledgeIngestClient

EVIDENCE = ROOT / "docs/evidence/maintenance-amd64-lab"
ENV = "maintenance-phase2-bea929d084ed"
TYPES = {
    "cowrie.session.connect": ("connected", "interaction", "port", None),
    "cowrie.login.success": ("authenticated", "reaction", "credential_lure", "authenticate"),
    "cowrie.command.input": ("operation", "reaction", "service", "execute"),
    "cowrie.session.closed": ("closed", "outcome", "service", None),
}


def observation(key, stamp, kind, layer, surface, reaction=None, session=None):
    metadata = {"kind": kind}
    if session:
        metadata["session_ref"] = hashlib.sha256(session.encode()).hexdigest()
    return InteractionObservation(
        observation_id=f"{ENV}-{key}", environment_id=ENV,
        package_id="municipal-maintenance-amd64", node_id="az06-amd64-lab",
        observed_at=stamp, observation_class=layer, surface=surface,
        reaction_kind=reaction, metadata=metadata,
        runtime_context=dict(selected_tier="standard", architecture="amd64",
                             runtime_adapter="docker_compose", active_components=["intranet-web", "maintenance-ssh"]),
    ).model_dump(mode="json")


def normalize(capture):
    rows = []
    for index, line in enumerate(capture["http"]):
        match = re.search(r'\[([^\]]+)\] "GET (/|/maintenance\.json) HTTP/1\.[01]" 200 ', line)
        if match:
            stamp = datetime.strptime(match[1], "%d/%b/%Y:%H:%M:%S %z")
            clue = match[2] == "/maintenance.json"
            rows.append(observation(f"http-{index}", stamp, "clue" if clue else "entry",
                                    "reaction" if clue else "interaction", "document", "read" if clue else None))
    for index, event in enumerate(capture["ssh"]):
        if event["eventid"] in TYPES:
            kind, layer, surface, reaction = TYPES[event["eventid"]]
            if kind == "operation" and event.get("input") == "cat /etc/issue":
                kind, surface, reaction = "synthetic_file_read", "file", "read"
            rows.append(observation(f"ssh-{index}", event["timestamp"], kind, layer,
                                    surface, reaction, event["session"]))
    return rows


def aggregate(rows, expected):
    missing = expected.keys() - {r["observation_id"] for r in rows}
    kinds = Counter(r["metadata"]["kind"] for r in rows)
    sessions = {}
    for row in rows:
        ref = row["metadata"].get("session_ref")
        if ref:
            sessions.setdefault(ref, set()).add(row["metadata"]["kind"])
    states = Counter()
    for ref, actions in sessions.items():
        if any(expected.get(uid) == ref for uid in missing) or not {"connected", "closed"} <= actions:
            states["incomplete"] += 1
        elif actions & {"operation", "synthetic_file_read"}:
            states["active"] += 1
        elif "authenticated" in actions:
            states["authenticated_idle"] += 1
    return dict(rows=len(rows), missing=len(missing), events=dict(kinds), sessions=dict(states))


def main(root):
    src = (EVIDENCE / "observations.json").read_bytes()
    assert hashlib.sha256(src).hexdigest() == json.loads((EVIDENCE / "reset.json").read_text())["observations_sha256"]
    capture = json.loads(src)
    baseline = normalize(capture)
    assert len(baseline) == 6
    marker = secrets.token_hex(24)
    for event in capture["ssh"]:
        event.update(username=marker, password=marker, private_key=marker)
    capture["http"][0] += marker
    capture["reply"] = marker
    assert normalize(capture) == baseline
    # Separate authenticated, complete synthetic session with no command.
    idle = [dict(e, session="synthetic-idle") for e in capture["ssh"]
            if e["eventid"] in ("cowrie.session.connect", "cowrie.login.success", "cowrie.session.closed")]
    capture["ssh"].extend(idle)
    full = normalize(capture)
    expected_sessions = {r["observation_id"]: r["metadata"].get("session_ref") for r in full}
    def check_private(payload):
        assert marker.encode() not in payload

    with knowledge_relay(root, ENV, check_private) as (relay, reader, bodies):
        # Withhold a known middle event while retaining both session boundaries.
        partial = [r for r in full if r["metadata"]["kind"] != "synthetic_file_read"]
        gap = aggregate(relay(partial), expected_sessions)
        assert gap["missing"] == 1 and gap["sessions"] == {"incomplete": 1, "authenticated_idle": 1}
        def knowledge_counts():
            advisory = reader.get_advisory(ENV).advisory
            assert advisory and advisory["metadata"]["observation_count"] == len(full)
            return advisory["metadata"]
        first = relay(full)
        before = knowledge_counts()
        replayed = relay(normalize(capture))
        assert before == knowledge_counts()
        assert first == replayed and len(first) == 9
        real_ids = {r["observation_id"] for r in baseline}
        real = aggregate([r for r in first if r["observation_id"] in real_ids], {uid: expected_sessions[uid] for uid in real_ids})
        combined = aggregate(first, expected_sessions)
        assert real["sessions"] == {"active": 1} and combined["sessions"] == {"active": 1, "authenticated_idle": 1}
        assert len(bodies) == 3
        for body in bodies:
            for forbidden in [marker, "lab-only-demo", "cat /etc/issue", '"password"', '"username"', '"private_key"']:
                assert forbidden.encode() not in body
        return dict(source_sha256=hashlib.sha256(src).hexdigest(), http_statuses=[202]*3,
                    real_capture=real, missing_command_test=gap, repaired=combined,
                    replay_duplicate_rows=len(full), replay_new_rows=0, identical_stored_rows=True,
                    knowledge_replay_metadata=before, wire_marker_absent=True)



@contextmanager
def knowledge_relay(root, environment_id, check_private):
    k = WORK / "Azazel-Knowledge"
    env = dict(os.environ, AZAZEL_ROOT=str(root), AZAZEL_CONFIG_DIR=str(k/"config"))

    def ctl(*args):
        return subprocess.check_output([sys.executable, *args], cwd=k, env=env, text=True, timeout=60)

    opts = ["--root", str(root), "--config-dir", str(k/"config")]
    ctl("azctl", "provision", *opts)
    added = ctl("azctl", "client", "add", *opts, "--key-id", "lab-edge", "--scopes", "ingest,read")
    token = re.search(r"token.*?:\s*(azcti_\S+)", added).group(1)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    app = subprocess.Popen([sys.executable, "-m", "uvicorn", "azazel_knowledge.api.app:app",
                            "--host", "127.0.0.1", "--port", str(port), "--log-level", "error"], cwd=k, env=env)
    bodies = []
    def inspect_body(event, args):
        if event == "urllib.Request" and args[0] == url + "/v1/deception-observations":
            payload = bytes(args[1])
            check_private(payload)
            bodies.append(payload)
    sys.addaudithook(inspect_body)
    try:
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except OSError:
                time.sleep(.1)
        edge = KnowledgeIngestClient(url, edge_node_id="maintenance-lab-edge", auth=KnowledgeAuthConfig(token=token))
        def relay(batch):
            result = edge.submit_observations(batch)
            assert result.http_status == 202, result.status
            ctl("-m", "azazel_knowledge.worker", *opts, "--once")
            with sqlite3.connect(root/"data/db/local.db") as db:
                raw = [s for s, in db.execute("SELECT raw FROM deception_observation WHERE environment_id=? ORDER BY observation_uid", (environment_id,))]
            check_private("".join(raw).encode())
            return [json.loads(s) for s in raw]

        reader = EffectivenessAdvisoryReader(url, auth=KnowledgeAuthConfig(token=token))
        yield relay, reader, bodies
    finally:
        app.terminate()
        app.wait(timeout=10)


def replay_web(root, capture_path):
    data = capture_path.read_bytes()
    capture = json.loads(data)
    records = capture["after_reset"]
    environment = capture["environment_id"]
    admission = json.loads(capture_path.with_name("canary-result.json").read_text())
    assert admission["teardown_readback"] and admission["observations"] == len(records)
    expected = {row["observation_id"] for row in records}
    assert not capture["before_marker"] and len(expected) == len(records) == 2
    for record in records:
        InteractionObservation.model_validate(record)
        assert record["environment_id"] == environment
        assert record["runtime_context"]["architecture"] == capture["architecture"]

    def check_private(payload):
        # The token uses exactly 43 URL-safe ASCII characters. Also detect
        # embedding in longer strings without retaining the secret itself.
        assert b"/__azazel_canary__/" not in payload
        for candidate in re.finditer(rb"(?=([A-Za-z0-9_-]{43}))", payload):
            assert hashlib.sha256(candidate[1]).hexdigest() != capture["token_sha256"]

    with knowledge_relay(root, environment, check_private) as (relay, reader, bodies):
        landed = relay(records[:1])
        missing = expected - {row["observation_id"] for row in landed}
        assert missing == {records[1]["observation_id"]}
        full = relay(records)
        advisory = reader.get_advisory(environment).advisory
        assert advisory and advisory["metadata"]["observation_count"] == 2
        replay = relay(records)
        assert replay == full and {row["observation_id"] for row in replay} == expected
        assert reader.get_advisory(environment).advisory["metadata"] == advisory["metadata"]
        assert len(bodies) == 3
        return dict(source_sha256=hashlib.sha256(data).hexdigest(), environment_id=environment,
                    package_digest=capture["package_digest"], architecture=capture["architecture"],
                    touches_before_marker=0, recorded_touches=len(expected), missing_after_partial=len(missing),
                    missing_after_repair=0, replay_new_rows=0, http_statuses=[202]*3,
                    advisory_metadata_identical=True, wire_and_storage_token_absent=True,
                    admission=admission["admission"], genuine_edge_approval=admission["genuine_edge_approval"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--web-export", type=Path, help="Replay the post-reset nginx canary export")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        result = replay_web(Path(tmp), args.web_export) if args.web_export else main(Path(tmp))
        print(json.dumps(result, indent=2))
