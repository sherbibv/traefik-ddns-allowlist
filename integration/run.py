#!/usr/bin/env python3
"""Run the plugin in a disposable, network-isolated real Traefik instance."""
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "traefik@sha256:00c9734983e74ae35a1fc18eaee9e9da13f3dde95c4e45b3b8c3b60e0dbd2d17"


def main():
    name = "ddns-plugin-integration-" + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory(prefix="ddns-plugin-integration-") as temporary:
        fixture = Path(temporary) / "fixture"
        env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64")
        subprocess.run(["go", "build", "-o", str(fixture), "."], cwd=ROOT / "integration/fixture", env=env, check=True)
        command = [
            "docker", "run", "--rm", "--name", name,
            "--platform", "linux/amd64", "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
            "--security-opt", "no-new-privileges", "--pids-limit", "128",
            "--memory", "384m", "--cpus", "2",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
            "--tmpfs", "/state:rw,noexec,nosuid,size=8m",
            "-v", f"{ROOT}:/plugins-local/src/github.com/sherbibv/traefik-ddns-allowlist:ro",
            "-v", f"{fixture}:/fixture:ro",
            "-v", f"{ROOT / 'integration/fixtures'}:/fixture-config:ro",
            "-v", f"{ROOT / 'integration/fixtures/resolv.conf'}:/etc/resolv.conf:ro",
            "--entrypoint", "/fixture", IMAGE,
        ]
        try:
            completed = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
            print(completed.stdout, end="")
            marker = "INTEGRATION_RESULTS="
            if marker not in completed.stdout:
                raise RuntimeError("The integration fixture did not report results")
            results, _ = json.JSONDecoder().raw_decode(completed.stdout.split(marker, 1)[1])
            expected = {name for path in (ROOT / "integration/fixture").glob("*.go")
                        for name in re.findall(r'check\("([^"\n]+)"', path.read_text())}
            reported = [item["name"] for item in results]
            if (completed.returncode or set(reported) != expected or len(reported) != len(expected)
                    or not all(item["passed"] for item in results)):
                print("Missing checks:", sorted(expected - set(reported)))
                raise RuntimeError("Integration checks failed or are incomplete")
            print(f"PASS: {len(results)} real-Traefik integration checks")
        finally:
            subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


if __name__ == "__main__":
    for executable in ["go", "docker"]:
        if shutil.which(executable) is None:
            raise SystemExit(f"Required executable not found: {executable}")
    main()