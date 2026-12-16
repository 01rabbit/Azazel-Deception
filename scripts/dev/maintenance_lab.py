"""Run the disposable amd64 nginx/Cowrie scenario. Pass a new evidence directory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import uuid

LAB = Path(__file__).resolve().parents[2] / "runtime/compose/maintenance-lab"
LOG = "var/log/cowrie/cowrie.json"


def run(*args, env=None):
    return subprocess.run(args, text=True, capture_output=True, check=True,
                          env=env, timeout=60).stdout.strip()


def exercise(output):
    output.mkdir(parents=True, exist_ok=False)
    project = "az06-lab-" + uuid.uuid4().hex[:12]
    compose = ["docker", "compose", "-p", project, "-f", str(LAB / "compose.yaml")]

    def fetch(path):
        return run(*compose, "exec", "-T", "web", "wget", "-Y", "off", "-qO-",
                   "http://web:8080" + path)

    def cowrie(script):
        return run(*compose, "exec", "-T", "maintenance", "python", "-c", script)

    def ready():
        for _ in range(60):
            if "Ready to accept SSH connections" in run(*compose, "logs", "maintenance"):
                return
            time.sleep(0.5)
        raise RuntimeError("Cowrie did not reach SSH readiness")

    try:
        run(*compose, "up", "-d")
        ready()
        network = project + "_lab"
        assert run("docker", "network", "inspect", "-f", "{{.Internal}}", network) == "true"
        for service in ("maintenance", "web"):
            config = json.loads(run("docker", "inspect", run(*compose, "ps", "-q", service)))[0]
            assert set(config["NetworkSettings"]["Networks"]) == {network}
            assert not config["HostConfig"]["PortBindings"]
            assert config["HostConfig"]["ReadonlyRootfs"]
            assert "ALL" in config["HostConfig"]["CapDrop"]
            assert run("docker", "image", "inspect", "-f", "{{.Architecture}}", config["Image"]) == "amd64"

        page = fetch("/")
        assert 'href="/maintenance.json"' in page
        clue = json.loads(fetch("/maintenance.json"))
        assert clue == {"host": "maintenance", "port": 2222, "user": "maint", "file": "/etc/issue"}
        client = run(*compose, "ps", "-q", "web")
        with tempfile.TemporaryDirectory() as tmp:
            ask = Path(tmp) / "askpass"
            ask.write_text("#!/bin/sh\necho lab-only-demo\n")
            ask.chmod(0o700)
            reply = run("ssh", "-F", "/dev/null", "-o", f"ProxyCommand=docker exec -i {client} nc %h %p",
                        "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={tmp}/hosts",
                        "-o", "PubkeyAuthentication=no", "-p", str(clue["port"]),
                        f"{clue['user']}@{clue['host']}", "cat " + clue["file"],
                        env={**os.environ, "SSH_ASKPASS_REQUIRE": "force", "SSH_ASKPASS": str(ask)})
        assert "Debian GNU/Linux" in reply
        records = [json.loads(line) for line in cowrie(f'print(open("{LOG}").read())').splitlines()]
        command = next(r for r in records if r.get("input") == "cat /etc/issue")
        session = command["session"]
        events = [{k: r[k] for k in ("timestamp", "eventid", "session", "input") if k in r}
                  for r in records if r.get("session") == session]
        ids = [e["eventid"] for e in events]
        assert ids.index("cowrie.login.success") < ids.index("cowrie.command.input") < ids.index("cowrie.session.closed")
        http = [line for line in run(*compose, "logs", "web").splitlines()
                if re.search(r'"GET /(?:maintenance\.json)? HTTP/1\.[01]" 200 ', line)]
        assert len(http) == 2
        evidence = output / "observations.json"
        evidence.write_text(json.dumps(dict(http=http, ssh=events, reply=reply), indent=2) + "\n")
        digest = hashlib.sha256(evidence.read_bytes()).hexdigest()
        before = run(*compose, "ps", "-q", "maintenance")
        cowrie('from pathlib import Path; Path("var/lib/cowrie/reset-probe").touch()')
        run(*compose, "down", "-v")
        run(*compose, "up", "-d")
        ready()
        assert before != run(*compose, "ps", "-q", "maintenance")
        cowrie(f'from pathlib import Path; assert not Path("var/lib/cowrie/reset-probe").exists(); '
               f'assert "{session}" not in Path("{LOG}").read_text()')
        assert json.loads(fetch("/maintenance.json")) == clue
        assert hashlib.sha256(evidence.read_bytes()).hexdigest() == digest
        (output / "reset.json").write_text(json.dumps(dict(
            previous_session=session, previous_session_absent=True, runtime_marker_absent=True,
            clue_restored=True, observations_sha256=digest, architecture="amd64",
            internal_network=True, host_ports_published=False), indent=2) + "\n")
    finally:
        run(*compose, "down", "-v")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    exercise(parser.parse_args().output)
