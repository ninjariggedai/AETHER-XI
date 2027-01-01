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


class DropFirstAckProxy:
    """TCP frame proxy that can drop ACKs and optionally break the peer connection."""
    def __init__(self, target_port: int, drop_all: bool = False,
                 disconnect_on_drop: bool = False):
        self.target_port = target_port
        self.drop_all = drop_all
        self.disconnect_on_drop = disconnect_on_drop
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = int(self.listener.getsockname()[1])
        self.dropped = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    @staticmethod
    def _read_exact(sock: socket.socket, size: int) -> bytes | None:
        chunks = bytearray()
        while len(chunks) < size:
            part = sock.recv(size - len(chunks))
            if not part:
                return None
            chunks.extend(part)
        return bytes(chunks)

    def _relay(self, source: socket.socket, destination: socket.socket,
               inspect_ack: bool) -> None:
        try:
            while True:
                header = self._read_exact(source, 130)
                if header is None:
                    return
                payload_len = int.from_bytes(header[126:130], "big")
                payload = self._read_exact(source, payload_len) if payload_len else b""
                if payload is None:
                    return
                frame_type = int.from_bytes(header[6:8], "big")
                if inspect_ack and frame_type == 8 and (self.drop_all or not self.dropped.is_set()):
                    self.dropped.set()
                    if self.disconnect_on_drop:
                        for sock in (source, destination):
                            try:
                                sock.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass
                        return
                    continue
                destination.sendall(header + payload)
        except (OSError, ConnectionError):
            return

    def _run(self) -> None:
        upstream = None
        downstream = None
        try:
            downstream, _ = self.listener.accept()
            upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=5)
            threading.Thread(target=self._relay, args=(downstream, upstream, False),
                             daemon=True).start()
            self._relay(upstream, downstream, True)
        except OSError:
            pass
        finally:
            for sock in (upstream, downstream, self.listener):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    def close(self) -> None:
        try:
            self.listener.close()
        except OSError:
            pass


def retry_after_lost_ack(binary: str) -> None:
    with tempfile.TemporaryDirectory(prefix="aether-retry-") as workdir:
        receiver_port, sender_port = free_port(), free_port()
        while sender_port == receiver_port:
            sender_port = free_port()
        receiver = Node(binary, receiver_port, workdir)
        proxy = None
        sender = None
        try:
            if not receiver.wait_for("AETHER", 5):
                raise SystemExit("Retry-test receiver failed to start:\n" + receiver.snapshot())
            proxy = DropFirstAckProxy(receiver_port)
            sender = Node(binary, sender_port, workdir, ("127.0.0.1", proxy.port))
            if not sender.wait_for("[secure]", 12) or not receiver.wait_for("[secure]", 12):
                raise SystemExit("Retry-test nodes did not authenticate.\nSender:\n"
                                 + sender.snapshot() + "\nReceiver:\n" + receiver.snapshot())
            marker = "AETHER_XI_RETRY_AFTER_DROPPED_ACK"
            sender.command("send all " + marker)
            if not sender.wait_for("[send] id=", 5):
                raise SystemExit("Sender did not emit a delivery ID:\n" + sender.snapshot())
            match = re.search(r"\[send\] id=([0-9a-f]{32})", sender.snapshot())
            if not match:
                raise SystemExit("Sender emitted a malformed delivery ID:\n" + sender.snapshot())
            message_id = match.group(1)
            if not receiver.wait_for(marker, 8):
                raise SystemExit("Retry-test receiver did not decrypt initial DATA:\n"
                                 + receiver.snapshot())
            if not proxy.dropped.wait(5):
                raise SystemExit("Proxy did not intercept the first ACK.")
            if not sender.wait_for("[ack]", 8):
                raise SystemExit("Sender did not receive the retry ACK:\n" + sender.snapshot())
            if not sender.wait_for("[retry]", 8):
                raise SystemExit("Sender did not emit a retransmission event:\n" + sender.snapshot())
            retry_lines = [line for line in sender.snapshot().splitlines()
                           if "[retry]" in line and f"id={message_id}" in line]
            if len(retry_lines) != 1:
                raise SystemExit(f"Expected one retry for {message_id}; got {len(retry_lines)}:\n"
                                 + sender.snapshot())
            if "attempt=1" not in retry_lines[0]:
                raise SystemExit("First retransmission had an unexpected attempt counter:\n"
                                 + retry_lines[0])
            if not sender.wait_for("[ack]", 8):
                raise SystemExit("Sender did not receive the retry ACK:\n" + sender.snapshot())
            delivered = sum(marker in line for line in receiver.snapshot().splitlines())
            if delivered != 1:
                raise SystemExit(f"Duplicate DATA reached the application {delivered} times:\n"
                                 + receiver.snapshot())
            if not any("status=matched" in line for line in sender.snapshot().splitlines()
                       if "[ack]" in line):
                raise SystemExit("Retry ACK did not match the original delivery:\n"
                                 + sender.snapshot())
            print("PASS: first ACK was dropped; sender retransmitted with the same delivery ID; "
                  "receiver ACKed the duplicate without redelivering the DATA.")
        finally:
            if sender is not None:
                sender.close()
            receiver.close()
            if proxy is not None:
                proxy.close()


def retry_after_sender_restart(binary: str) -> None:
    with tempfile.TemporaryDirectory(prefix="aether-restart-") as workdir:
        receiver_port, sender_port = free_port(), free_port()
        while sender_port == receiver_port:
            sender_port = free_port()
        receiver = Node(binary, receiver_port, workdir)
        proxy = None
        sender = None
        restarted = None
        try:
            if not receiver.wait_for("AETHER", 5):
                raise SystemExit("Restart-test receiver failed to start:\n" + receiver.snapshot())
            proxy = DropFirstAckProxy(receiver_port)
            sender = Node(binary, sender_port, workdir, ("127.0.0.1", proxy.port))
            if not sender.wait_for("[secure]", 12) or not receiver.wait_for("[secure]", 12):
                raise SystemExit("Restart-test nodes did not authenticate.")
            marker_text = "AETHER_XI_DURABLE_RESTART_RECOVERY"
            sender.command("send all " + marker_text)
            if not sender.wait_for("[send] id=", 5):
                raise SystemExit("Initial sender did not create a delivery ID.")
            if not receiver.wait_for(marker_text, 8):
                raise SystemExit("Receiver did not receive initial DATA.")
            if not proxy.dropped.wait(5):
                raise SystemExit("Proxy did not drop the first ACK.")
            sender.process.kill()
            sender.process.wait(timeout=3)
            sender = None
            restarted = Node(binary, sender_port, workdir, ("127.0.0.1", receiver_port))
            if not restarted.wait_for("[delivery] recovered 1 pending", 8):
                raise SystemExit("Restarted sender did not recover its journal:\n"
                                 + restarted.snapshot())
            if not restarted.wait_for("[ack]", 12):
                raise SystemExit("Recovered delivery did not receive an ACK:\n"
                                 + restarted.snapshot())
            ack_lines = [line for line in restarted.snapshot().splitlines() if "[ack]" in line]
            if not any("status=matched" in line for line in ack_lines):
                raise SystemExit("Recovered delivery ACK did not match:\n" + restarted.snapshot())
            delivered = sum(marker_text in line for line in receiver.snapshot().splitlines())
            if delivered != 1:
                raise SystemExit(f"Restart retransmission delivered {delivered} application copies.")
            print("PASS: pending DATA survived sender termination, recovered after restart, "
                  "and was ACKed without duplicate application delivery.")
        finally:
            if sender is not None:
                sender.close()
            if restarted is not None:
                restarted.close()
            receiver.close()
            if proxy is not None:
                proxy.close()


def reject_corrupt_journal_records(binary: str) -> None:
    with tempfile.TemporaryDirectory(prefix="aether-corrupt-journal-") as workdir:
        port = free_port()
        first = Node(binary, port, workdir)
        try:
            if not first.wait_for("AETHER", 5):
                raise SystemExit("Corruption-test node failed to start:\\n" + first.snapshot())
        finally:
            first.close()

        journal_dir = Path(workdir) / ".aether" / f"deliveries-{port}"
        journal_dir.mkdir(parents=True, exist_ok=True)
        (journal_dir / "truncated.pending").write_bytes(b"AXDJ\\x01")
        (journal_dir / "bad-checksum.pending").write_bytes(
            b"not a valid AETHER XI delivery journal record"
        )

        restarted = Node(binary, port, workdir)
        try:
            if not restarted.wait_for("AETHER", 5):
                raise SystemExit("Node failed to start with corrupt journal files:\\n"
                                 + restarted.snapshot())
            if "[delivery] recovered" in restarted.snapshot():
                raise SystemExit("Corrupt journal records were incorrectly recovered:\\n"
                                 + restarted.snapshot())
            print("PASS: truncated and malformed journal records were ignored safely at startup.")
        finally:
            restarted.close()


def fanout_peer_ack_isolation(binary: str) -> None:
    """A peer disconnect after DATA must not clear another recipient's obligation."""
    with tempfile.TemporaryDirectory(prefix="aether-fanout-") as workdir:
        receiver_a_port, receiver_b_port, sender_port = free_port(), free_port(), free_port()
        while len({receiver_a_port, receiver_b_port, sender_port}) != 3:
            receiver_b_port, sender_port = free_port(), free_port()
        receiver_a = Node(binary, receiver_a_port, workdir)
        receiver_b = Node(binary, receiver_b_port, workdir)
        proxy = None
        sender = None
        try:
            if not receiver_a.wait_for("AETHER", 5) or not receiver_b.wait_for("AETHER", 5):
                raise SystemExit("Fan-out isolation receivers failed to start.")
            proxy = DropFirstAckProxy(receiver_b_port, drop_all=True, disconnect_on_drop=True)
            sender = Node(binary, sender_port, workdir,
                          [("127.0.0.1", receiver_a_port), ("127.0.0.1", proxy.port)])
            if not sender.wait_for_count("[secure]", 2, 15):
                raise SystemExit("Fan-out isolation sender did not authenticate both peers.\n"
                                 + sender.snapshot())
            if not receiver_a.wait_for("[secure]", 12) or not receiver_b.wait_for("[secure]", 12):
                raise SystemExit("Fan-out isolation receivers did not authenticate the sender.")

            marker = "AETHER_XI_FANOUT_ACK_ISOLATION"
            sender.command("send all " + marker)
            if not receiver_a.wait_for(marker, 8) or not receiver_b.wait_for(marker, 8):
                raise SystemExit("Both fan-out recipients did not accept DATA.\nA:\n"
                                 + receiver_a.snapshot() + "\nB:\n" + receiver_b.snapshot())
            if not proxy.dropped.wait(8):
                raise SystemExit("The proxy did not intercept the second recipient ACK.")
            if not sender.wait_for("status=matched pending=1", 8):
                raise SystemExit("The first recipient ACK did not leave exactly one obligation pending.\n"
                                 + sender.snapshot())
            ack_lines = [line for line in sender.snapshot().splitlines() if "[ack]" in line]
            matched = [line for line in ack_lines if "status=matched" in line]
            if len(matched) != 1 or "pending=1" not in matched[0]:
                raise SystemExit("ACK from one recipient incorrectly cleared or duplicated another "
                                 "recipient's state.\n" + sender.snapshot())
            print("PASS: both peers accepted broadcast DATA; one peer disconnected after its ACK "
                  "was intercepted; the other ACK matched only its own obligation and left one pending.")
        finally:
            if sender is not None:
                sender.close()
            if proxy is not None:
                proxy.close()
            receiver_b.close()
            receiver_a.close()


if __name__ == "__main__":
    main()
    retry_after_lost_ack(str(Path("aether_xi").resolve()))
    retry_after_sender_restart(str(Path("aether_xi").resolve()))
    reject_corrupt_journal_records(str(Path("aether_xi").resolve()))
    fanout_peer_ack_isolation(str(Path("aether_xi").resolve()))
