"""Helpers restricted to the isolated local QA deployment."""
import os
from pathlib import Path
import sys
import subprocess
import time
import json
import uuid
import requests
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
DC = ["docker", "compose", "-p", "sentinelhunt-demo", "--env-file", ".qa/test.env",
      "-f", "docker-compose.yml", "-f", "compose.test.yml"]
api = "http://127.0.0.1:38000/api"
auth = {"Authorization": "Bearer " + os.environ["THAP_TOKEN"]}
evidence = ROOT / "tests/real_world/evidence"
evidence.mkdir(exist_ok=True)


def compose(*args):
    return subprocess.check_output(DC + list(args), text=True, stderr=subprocess.DEVNULL).strip()


def sql(query):
    return compose("exec", "-T", "postgres", "psql", "-U", "thap", "-d", "thap_test", "-At", "-c", query)


def result(case, **fields):
    text = json.dumps(fields, indent=2)
    (evidence / (case + ".json")).write_text(text)
    print(case, text[:420], flush=True)


def call(method, path, **kwargs):
    r = requests.request(method, api + path, timeout=12, headers=kwargs.pop("headers", auth), **kwargs)
    r.raise_for_status()
    return r.json()


@contextmanager
def enrolled(source="process_monitor"):
    alias = "thap-test-" + uuid.uuid4().hex[:14]
    credential = call("POST", "/events/credentials", json=dict(name=alias, source=source))
    try:
        yield credential, alias
    finally:
        call("DELETE", "/events/credentials/" + credential["id"])


def monitor(credential, alias, interval=1, diagnostics=None):
    env = {**os.environ, "THAP_HOST_ALIAS": alias, "THAP_INGEST_KEY": credential["key"],
           "THAP_API_URL": api[:-4], "THAP_POLL_INTERVAL": str(interval), "THAP_SPOOL": str(ROOT/".qa"/alias)}
    env.pop("THAP_TOKEN", None)
    # Use the project runtime packages with a direct Python process on Windows.
    # The venv redirector would hide CPU/RSS and process termination behind a child.
    packages = ROOT / ".qa" / "collector-runtime" / "Lib" / "site-packages"
    if packages.is_dir():
        env["PYTHONPATH"] = str(packages)
    return subprocess.Popen([sys.executable, "collectors/live_agent/psutil_agent.py"], env=env,
                            stdout=subprocess.DEVNULL, stderr=diagnostics or subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(10)
