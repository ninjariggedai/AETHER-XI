#!/usr/bin/env python3
"""Two-process encrypted transport smoke test for the native AETHER XI node."""
from __future__ import annotations

import os
import re
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path


class Node:
    def __init__(self, binary: str, port: int, workdir: str, peer: tuple[str, int] | None = None):
        env = os.environ.copy()
        env["AETHER_IDENTITY_FILE"] = str(Path(workdir) / f"identity-{port}.bin")
        args = [binary, str(port)]
        if peer:
            args.extend([peer[0], str(peer[1])])
        self.process = subprocess.Popen(
            args, cwd=workdir, env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        self.output: list[str] = []
        self.condition = threading.Condition()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            with self.condition:
                self.output.append(line.rstrip("\n"))
                self.condition.notify_all()

    def command(self, command: str) -> None:
        if self.process.poll() is not None:
            raise RuntimeError(f"node exited before command: {self.snapshot()}")
        assert self.process.stdin is not None
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()

    def wait_for(self, needle: str, timeout: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout
        with self.condition:
            while True:
                if any(needle in line for line in self.output):
                    return True
                if self.process.poll() is not None:
                    return False
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self.condition.wait(min(remaining, 0.2))

    def snapshot(self) -> str:
        with self.condition:
            return "\n".join(self.output[-80:])

    def close(self) -> None:
        if self.process.poll() is None:
            try:
                self.command("quit")
                self.process.wait(timeout=3)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                self.process.terminate()
                try:
                    self.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
        if self.process.stdout:
            self.process.stdout.close()
        if self.process.stdin:
            self.process.stdin.close()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def main() -> None:
    binary = str(Path("aether_xi").resolve())
    with tempfile.TemporaryDirectory(prefix="aether-two-node-") as workdir:
        port_a, port_b = free_port(), free_port()
        while port_a == port_b:
            port_b = free_port()
        a = Node(binary, port_a, workdir)
        b = None
        try:
            if not a.wait_for("AETHER", 5):
                raise SystemExit("Node A failed to start:\n" + a.snapshot())
            b = Node(binary, port_b, workdir, ("127.0.0.1", port_a))
            if not b.wait_for("[secure]", 12):
                raise SystemExit("Node B did not authenticate Node A:\n" + b.snapshot())
            if not a.wait_for("[secure]", 12):
                raise SystemExit("Node A did not authenticate Node B:\n" + a.snapshot())

            marker = "AETHER_XI_TWO_NODE_DELIVERY_CHECK"
            b.command("send all " + marker)
            if not b.wait_for("[send] id=", 5):
                raise SystemExit("Node B did not emit a delivery message ID:\n" + b.snapshot())
            match = re.search(r"\\[send\\] id=([0-9a-f]{32})", b.snapshot())
            if not match:
                raise SystemExit("Node B emitted a malformed delivery message ID:\n" + b.snapshot())
            message_id = match.group(1)
            if not a.wait_for(marker, 8):
                raise SystemExit("Encrypted payload was not observed by Node A.\nA:\n"
                                 + a.snapshot() + "\nB:\n" + b.snapshot())
            if not b.wait_for("[ack]", 8):
                raise SystemExit("Node B did not observe an ACK.\nA:\n"
                                 + a.snapshot() + "\nB:\n" + b.snapshot())
            if f"[ack]" not in b.snapshot() or f"id={message_id}" not in b.snapshot().split("[ack]", 1)[-1]:
                raise SystemExit(
                    "ACK did not echo the original DATA message ID "
                    f"{message_id}.\nB:\n" + b.snapshot()
                )
            print("PASS: authenticated encrypted delivery and matching 128-bit ACK correlation.")
        finally:
            if b is not None:
                b.close()
            a.close()


if __name__ == "__main__":
    main()
