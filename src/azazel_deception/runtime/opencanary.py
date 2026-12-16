"""Opt-in, bounded local OpenCanary JSONL import into an AZ-06 evidence chain."""
from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import re
import stat
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from azazel_fabric.deception_contracts import InteractionObservation

from .observation import InteractionObserver

LINE_LIMIT = 16 * 1024
POLL_LIMIT = 64
CHECKPOINT_RESERVE = 16 * 1024
CHAIN_LIMIT = 8 * 1024 * 1024
CURSOR = "opencanary-cursor/v1"
SCOPE_ID = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}\Z")
TYPES = {3000: "http", 3001: "http", 3002: "http", 3003: "http",
         4000: "ssh", 4001: "ssh", 4002: "ssh"}


@contextmanager
def _source(path):
    if not path.is_absolute() or ".." in path.parts or not path.name:
        raise ValueError("source must be an absolute local path")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open("/", flags)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("source must be a single-link regular file")
            if info.st_mode & stat.S_IWOTH:
                raise ValueError("source must not be world-writable")
            yield stream, info
    finally:
        os.close(parent)


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _anchor(stream, offset):
    start = max(0, offset - 256)
    stream.seek(start)
    return _digest(stream.read(offset - start))


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def _project(raw, source_id, observer):
    event = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                       parse_constant=_invalid_constant)
    if not isinstance(event, dict) or event.get("node_id") != source_id:
        raise ValueError("unexpected sensor identity")
    kind = event.get("logtype")
    if type(kind) is not int or type(event.get("logdata")) is not dict:
        raise ValueError("invalid event")
    if kind not in TYPES:
        return None
    timestamp = event["utc_time"]
    if not isinstance(timestamp, str) or len(timestamp) > 40 or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})?", timestamp
    ):
        raise ValueError("invalid UTC time")
    observed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if observed.tzinfo is None:
        observed = observed.replace(tzinfo=timezone.utc)
    metadata = {"sensor_id": source_id, "sensor_type": "opencanary", "logtype": kind,
                "protocol": TYPES[kind], "time_source": "sensor_reported"}
    for direction in ("src", "dst"):
        address = event[direction + "_host"]
        if type(address) is not str or len(address) > 64 or "%" in address:
            raise ValueError("invalid address")
        # The upstream logger explicitly uses an empty host and -1 port for
        # unavailable endpoints. Preserve unknown without inventing an address.
        metadata[direction + "_ip_version"] = ipaddress.ip_address(address).version if address else None
        port = event[direction + "_port"]
        if type(port) is not int or not -1 <= port <= 65535:
            raise ValueError("invalid port")
    metadata["dst_port"] = None if event["dst_port"] == -1 else event["dst_port"]
    digest = _digest(raw)
    identity = _digest(json.dumps([observer.environment_id, source_id, digest]).encode())
    auth = kind in (3001, 4002)
    return InteractionObservation(
        observation_id="oc-" + identity, environment_id=observer.environment_id,
        node_id=observer.node_id, package_id=observer.package_id, runtime_context=observer.runtime_context,
        observed_at=observed.astimezone(timezone.utc), observation_class="reaction" if auth else "interaction",
        surface="service", reaction_kind="authenticate" if auth else None,
        evidence_refs=["sha256:" + digest], metadata=metadata,
    ).model_dump(mode="json")


def _invalid_constant(value):
    raise ValueError("invalid JSON number")


def poll_jsonl(observer: InteractionObserver, path: Path, *, source_id: str, enabled: bool = False):
    """Poll one configured source. The owning runtime serializes polls per environment."""
    if enabled is False:
        return {"disabled": 1}
    if enabled is not True:
        raise ValueError("enabled must be a boolean")
    if not isinstance(source_id, str) or not SCOPE_ID.fullmatch(source_id) or not SCOPE_ID.fullmatch(observer.environment_id):
        raise ValueError("invalid configured scope")
    # The evidence writer is owned by one runtime. Also serialize concurrent
    # import callers, including an overlapping manual replay/restart.
    fd = os.open(observer.state.root / "evidence", os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"backpressure": 1}
        return _poll(observer, path, source_id)
    finally:
        os.close(fd)


def _poll(observer, path, source_id):
    store = observer.state
    env = observer.environment_id
    evidence = store.evidence_path(env)
    # Reserve space for lifecycle evidence. Stop before reading another source
    # chunk if the finite import budget has been consumed.
    if evidence.exists() and evidence.stat().st_size >= CHAIN_LIMIT - CHECKPOINT_RESERVE:
        return {"backpressure": 1}
    snapshot = store.read_evidence_snapshot(env)
    if snapshot and not store.verify_evidence_chain(env):
        raise ValueError("invalid evidence chain")
    known = set()
    previous = {}
    for line in (snapshot or "").splitlines():
        row = json.loads(line)
        if row.get("schema_version") == CURSOR and row["source_id"] == source_id:
            previous = row
        elif "observation_id" in row:
            known.add(row["observation_id"])
    counts = Counter()
    quarantine = []
    with _source(path) as (stream, info):
        identity = [info.st_dev, info.st_ino]
        offset = previous.get("offset", 0)
        discard = previous.get("discard", False)
        if previous and (identity != previous["identity"] or info.st_size < offset
                         or _anchor(stream, offset) != previous["anchor"]):
            counts["rotation_or_rewrite_gap"] += 1
            offset, discard = 0, False
        latest = previous.get("latest_utc")
        stream.seek(max(0, offset - 256))
        tail = stream.read(offset - stream.tell())
        for _ in range(POLL_LIMIT):
            if evidence.exists() and evidence.stat().st_size >= CHAIN_LIMIT - CHECKPOINT_RESERVE:
                counts["backpressure"] += 1
                break
            start = stream.tell()
            raw = stream.readline(LINE_LIMIT + 1)
            if not raw:
                break
            complete = raw.endswith(b"\n")
            if complete or discard or len(raw) > LINE_LIMIT:
                tail = (tail + raw)[-256:]
            if discard:
                discard = not complete
                continue
            if len(raw) > LINE_LIMIT:
                counts["oversize_loss"] += 1
                discard = not complete
                continue
            if not complete:
                stream.seek(start)
                break
            try:
                obs = _project(raw, source_id, observer)
            except (KeyError, ValueError, OverflowError, RecursionError):
                counts["quarantined"] += 1
                quarantine.append(_digest(raw))
                continue
            if obs is None:
                counts["unsupported"] += 1
            elif obs["observation_id"] in known:
                counts["duplicates"] += 1
            else:
                stamp = datetime.fromisoformat(obs["observed_at"].replace("Z", "+00:00"))
                if latest and stamp < datetime.fromisoformat(latest):
                    counts["out_of_order"] += 1
                else:
                    latest = stamp.isoformat()
                store.append_evidence(env, obs)
                known.add(obs["observation_id"])
                counts["accepted"] += 1
        end = stream.tell()
        anchor = _digest(tail)
        if _anchor(stream, end) != anchor:
            # Concurrent copy-truncate/regrow. Revisit the source; already
            # appended observations retain their deterministic identities.
            counts["rotation_or_rewrite_gap"] += 1
            end, discard, anchor = 0, False, _digest(b"")
        if end != offset or counts or (not previous and info.st_size):
            store.append_evidence(env, dict(schema_version=CURSOR, source_id=source_id,
                                            offset=end, identity=identity, anchor=anchor,
                                            discard=discard, latest_utc=latest, counts=dict(counts), quarantine_sha256=quarantine))
        counts["remaining_bytes"] = max(0, info.st_size - end)
    return dict(counts)
