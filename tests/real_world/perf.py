"""Private Compose lab only. Never bind a port or reuse a database."""
from pathlib import Path
import json
import subprocess
import sys
import uuid

root = Path(__file__).resolve().parents[2]
name = "thap-test-" + uuid.uuid4().hex[:12]
dc = ["docker", "compose", "-p", name, "--env-file", ".qa/test.env",
      "-f", "docker-compose.yml", "-f", "compose.test.yml", "-f", "compose.load.yml"]


def run(*args, **kw):
    return subprocess.run(dc + list(args), check=True, cwd=root, **kw)


if __name__ == "__main__":
    cases = sys.argv[1:]
    assert cases and set(cases) <= {"probe", "P01", "P02", "P04"}
    config = json.loads(run("config", "--format", "json", capture_output=True).stdout)
    assert config["name"] == name
    assert config["networks"]["thap_net"]["internal"]
    for key in ("postgres", "redis", "backend", "worker"):
        s = config["services"][key]
        assert not s.get("ports") and not s.get("container_name")
        for vol in s.get("volumes", []):
            assert config["volumes"][vol["source"]]["name"].startswith(name + "_")
    assert not run("ps", "-aq", capture_output=True).stdout.strip()
    print(name, cases, flush=True)
    try:
        run("up", "-d", "--no-build", "--wait", "backend", "worker")
        for case in cases:
            script = Path(__file__).with_name("search_fixture.py" if case == "P04" else "traffic.py")
            with (root / ".qa" / (case + "-progress.log")).open("w") as log:
                p = subprocess.Popen(dc+["exec","-T","backend","python","-u","-",case,name],
                                     cwd=root, stdin=subprocess.PIPE, stdout=log)
                p.communicate(script.read_bytes())
                if p.returncode:
                    raise RuntimeError(case)
            rows = (root / ".qa" / (case + "-progress.log")).read_text().splitlines()
            summary = json.loads(rows[-1])
            assert summary["lab"] == name
            dest = root / ("tests/real_world/evidence" if case != "probe" else ".qa")
            (dest / (case + ".json")).write_text(json.dumps(summary,indent=2))
            print(summary, flush=True)
            if case == "P01":
                run_data, = summary["samples"]
                assert run_data["seconds"] == 1800 and run_data["rate"] == 100
                assert run_data["submitted"] == run_data["stored"] == 180000
                assert run_data["send_seconds"] <= 1801
                assert run_data["missing"] == run_data["unexpected"] == run_data["duplicates"] == 0
                assert run_data["committed_alerts"] == run_data["probes"] == 1800
                assert run_data["alert_p95_s"] < 10
            elif case == "P02":
                assert [run["rate"] for run in summary["samples"]] == [500,1000]
                for data in summary["samples"]:
                    assert data["submitted"] == data["rate"] * data["seconds"]
            elif case == "P04":
                assert summary["count"] == 10000000 and len(summary["seconds"]) == 10
                assert max(summary["seconds"]) < 3
    finally:
        run("down", "--volumes", "--timeout", "15")
        assert not run("ps", "-aq", capture_output=True).stdout.strip()
