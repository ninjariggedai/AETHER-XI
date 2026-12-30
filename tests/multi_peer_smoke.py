#!/usr/bin/env python3
"""Three-process multi-peer encrypted transport and ACK-correlation test for the native AETHER XI node."""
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
    def __init__(self, binary: str, port: int, workdir: str, peer: tuple[str, int] | list[tuple[str, int]] | None = None):
        env = os.environ.copy()
        env["AETHER_IDENTITY_FILE"] = str(Path(workdir) / f"identity-{port}.bin")
        args = [binary, str(port)]
        if peer:
            peers = [peer] if isinstance(peer, tuple) else peer
            for host, peer_port in peers:
                args.extend([host, str(peer_port)])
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

    def wait_for_count(self, needle: str, count: int, timeout: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout
        with self.condition:
            while True:
                if sum(needle in line for line in self.output) >= count:
                    return True
                if self.process.poll() is not None:
                    return False
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self.condition.wait(min(remaining, 0.2))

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
    with tempfile.TemporaryDirectory(prefix="aether-multi-node-") as workdir:
        port_a, port_b, port_c = free_port(), free_port(), free_port()
        while len({port_a, port_b, port_c}) != 3:
            port_b, port_c = free_port(), free_port()
        a = Node(binary, port_a, workdir)
        c = Node(binary, port_c, workdir)
        b = None
        try:
            if not a.wait_for("AETHER", 5) or not c.wait_for("AETHER", 5):
                raise SystemExit("A receiver node failed to start.\nA:\n"
                                 + a.snapshot() + "\nC:\n" + c.snapshot())
            b = Node(binary, port_b, workdir,
                     [("127.0.0.1", port_a), ("127.0.0.1", port_c)])
            if not b.wait_for_count("[secure]", 2, 15):
                raise SystemExit("Sender did not authenticate both receivers:\n" + b.snapshot())
            if not a.wait_for("[secure]", 12) or not c.wait_for("[secure]", 12):
                raise SystemExit("Both receivers did not authenticate the sender.\nA:\n"
                                 + a.snapshot() + "\nC:\n" + c.snapshot())

            marker = "AETHER_XI_MULTI_PEER_BROADCAST_CHECK"
            b.command("send all " + marker)
            if not b.wait_for("[send] id=", 5):
                raise SystemExit("Sender did not emit a delivery message ID:\n" + b.snapshot())
            match = re.search(r"\[send\] id=([0-9a-f]{32})", b.snapshot())
            if not match:
                raise SystemExit("Sender emitted a malformed delivery message ID:\n" + b.snapshot())
            message_id = match.group(1)

            if not a.wait_for(marker, 8) or not c.wait_for(marker, 8):
                raise SystemExit("Broadcast was not independently decrypted by both receivers.\nA:\n"
                                 + a.snapshot() + "\nC:\n" + c.snapshot() + "\nB:\n" + b.snapshot())
            if not b.wait_for_count("[ack]", 2, 8):
                raise SystemExit("Sender did not receive ACKs from both peers.\nB:\n" + b.snapshot())
            matching_acks = [
                line for line in b.snapshot().splitlines()
                if "[ack]" in line and f"id={message_id}" in line
            ]
            if len(matching_acks) != 2:
                raise SystemExit(
                    f"Expected two ACKs echoing {message_id}; received {len(matching_acks)}.\n"
                    + b.snapshot()
                )
            if sum("status=matched" in line for line in matching_acks) != 2:
                raise SystemExit("ACKs were received but did not match both pending peer deliveries.\\n"
                                 + b.snapshot())
            print("PASS: three nodes authenticated; broadcast DATA was independently decrypted "
                  "by two peers; both ACKs echoed the same 128-bit message ID.")
        finally:
            if b is not None:
                b.close()
            c.close()
            a.close()


if __name__ == "__main__":
    main()
