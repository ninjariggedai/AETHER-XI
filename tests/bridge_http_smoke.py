#!/usr/bin/env python3
"""Exercise the local HTTP bridge against a real native node process."""
from __future__ import annotations

import http.client
import json
import os
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def request(port: int, method: str, path: str, body: bytes | None = None,
            headers: dict[str, str] | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    conn.request(method, path, body=body, headers=headers or {})
    response = conn.getresponse()
    data = response.read()
    result = (response.status, data)
    conn.close()
    return result


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    binary = str((root / "aether_xi").resolve())
    web_port, node_port = free_port(), free_port()
    while node_port == web_port:
        node_port = free_port()

    with tempfile.TemporaryDirectory(prefix="aether-bridge-test-") as workdir:
        env = os.environ.copy()
        env["AETHER_WEB_PORT"] = str(web_port)
        env["AETHER_IDENTITY_FILE"] = str(Path(workdir) / "identity.bin")
        proc = subprocess.Popen(
            ["python3", str(root / "src/aether_control.py"), binary, str(node_port)],
            cwd=workdir, env=env, stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 8
            status = 0
            while time.monotonic() < deadline:
                try:
                    status, body = request(web_port, "GET", "/api/status")
                    break
                except OSError:
                    time.sleep(0.1)
            if status != 200:
                raise SystemExit("Bridge /api/status did not become available")
            data = json.loads(body)
            if data.get("online") is not True:
                raise SystemExit("Bridge did not report the native node online")

            code, body = request(web_port, "GET", "/")
            if code != 200 or b"<!doctype html" not in body.lower():
                raise SystemExit("Bridge did not serve its local UI")

            payload = json.dumps({"command": "help"}).encode()
            code, body = request(web_port, "POST", "/api/command", payload,
                                 {"Content-Type": "application/json",
                                  "Origin": f"http://127.0.0.1:{web_port}"})
            if code != 200 or "output" not in json.loads(body):
                raise SystemExit("Bridge command endpoint failed")

            # A permitted first verb must not be able to smuggle a second
            # native CLI command through the shared stdin stream.
            injected = json.dumps({"command": "help\\nquit"}).encode()
            code, body = request(web_port, "POST", "/api/command", injected,
                                 {"Content-Type": "application/json",
                                  "Origin": f"http://127.0.0.1:{web_port}"})
            rejected = json.loads(body).get("output", [])
            if code != 200 or not any("control characters" in line for line in rejected):
                raise SystemExit("Bridge did not reject a multiline CLI injection")
            code, body = request(web_port, "GET", "/api/status")
            if code != 200 or json.loads(body).get("online") is not True:
                raise SystemExit("Multiline command affected the native node process")

            code, _ = request(web_port, "POST", "/api/command", payload,
                              {"Content-Type": "application/json",
                               "Origin": "https://attacker.invalid"})
            if code != 403:
                raise SystemExit("Bridge did not reject a foreign Origin")

            code, _ = request(web_port, "POST", "/api/command", payload,
                              {"Content-Type": "application/json"})
            if code != 403:
                raise SystemExit("Bridge accepted a write without an Origin header")

            code, _ = request(web_port, "POST", "/api/command", payload,
                              {"Content-Type": "text/plain",
                               "Origin": f"http://127.0.0.1:{web_port}"})
            if code != 415:
                raise SystemExit("Bridge did not require application/json")

            conn = http.client.HTTPConnection("127.0.0.1", web_port, timeout=2)
            conn.request("POST", "/api/command", payload,
                         {"Content-Type": "application/json",
                          "Origin": f"http://127.0.0.1:{web_port}",
                          "Host": f"attacker.invalid:{web_port}"})
            response = conn.getresponse()
            response.read()
            conn.close()
            if response.status != 403:
                raise SystemExit("Bridge accepted a non-loopback Host header")

            print("PASS: bridge serves UI/status, accepts a same-origin CLI request, "
                  "and rejects multiline CLI injection, missing/foreign Origin, hostile Host, and non-JSON writes.")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    main()
