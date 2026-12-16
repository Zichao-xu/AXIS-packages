"""Optional measurements on the existing registration socket. No route changes."""

import secrets
import socket
import struct
import time

SOURCE = struct.Struct("!4sH")
MARK = b"AXFC"


def sources(stack, primary, alternate, port):
    if not primary and not alternate:
        return []
    if not primary:
        raise ValueError("UDP filtering checks require an IPv4 hub address")
    if primary == alternate:
        raise ValueError("use a different local IPv4 address for filtering checks")
    sockets = []
    for addr in [(primary, 0)] + ([(alternate, port)] if alternate else []):
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.bind(addr)
        sock.setblocking(False)
        sockets.append(sock)
    return sockets


def offer(sockets):
    frame = b"Z"
    for sock in sockets:
        ip, port = sock.getsockname()
        frame += SOURCE.pack(socket.inet_aton(ip), port)
    return frame


class Measurement:
    """Only the verified registration tuple may receive alternate-source checks."""

    def __init__(self, sockets):
        self.sockets = sockets
        self.rounds = {}
        self.samples = {}
        self.target = None
        self.next_check = 0
        self.deadline = 0

    def start(self, kind, token):
        self.rounds[kind] = token, False

    def confirm(self, kind, addr, cookie):
        if kind not in self.rounds or self.rounds[kind][0] != cookie:
            return
        token, _ = self.rounds[kind]
        self.rounds[kind] = token, True
        if kind != b"E":
            return
        if addr != self.target:
            self.samples.clear()
            self.deadline = 0
            self.target = addr
        now = time.monotonic()
        if now < self.next_check or addr[1] < 1024:
            return
        self.next_check = now + 30
        self.deadline = now + 5
        for index, sock in enumerate(self.sockets):
            proof = secrets.token_bytes(32)
            try:
                sock.sendto(MARK + proof, addr)
            except OSError:
                continue
            self.samples[index] = proof

    def returned(self, index, proof):
        if (
            time.monotonic() < self.deadline
            and proof
            and self.samples.get(index) == proof
        ):
            self.samples[index] = None

    def report(self, tokens):
        for kind, (token, confirmed) in self.rounds.items():
            # A consumed cookie proves arrival at the hub. Only the matching
            # challenge returned over the authenticated stream proves return.
            status = 0 if token in tokens else 2 if confirmed else 1
            yield b"R" + kind + bytes([status])
        self.rounds.clear()
        if self.deadline and time.monotonic() >= self.deadline:
            self.deadline = 0
            yield b"RF" + bytes(
                0 if i not in self.samples else 1 if self.samples[i] else 2
                for i in range(2)
            )
            self.samples.clear()


class Diagnostics:
    def __init__(self):
        self.sources = {}
        self.last = {}

    def configure(self, data, hub):
        if data == b"Z" and not hub[0]:
            return True
        if len(data) not in (7, 13) or not hub[0]:
            return False
        entries = [
            (socket.inet_ntoa(ip), port) for ip, port in SOURCE.iter_unpack(data[1:])
        ]
        host, port = entries[0]
        if host != hub[0] or port == hub[1] or port < 1024:
            return False
        if len(entries) == 2 and (entries[1][0] == host or entries[1][1] != hub[1]):
            return False
        self.sources = {addr: i for i, addr in enumerate(entries)}
        return True

    def response(self, data, addr):
        if addr in self.sources and len(data) == 36 and data.startswith(MARK):
            return b"J" + bytes([self.sources[addr]]) + data[4:]
        return None

    def display(self, data):
        kind = data[1:2]
        if self.last.get(kind) == data or any(v > 2 for v in data[2:]):
            return
        if kind in (b"E", b"V") and len(data) == 3:
            family = "IPv4" if kind == b"E" else "IPv6"
            state = (
                "outbound unseen, return unknown",
                "outbound seen, return unconfirmed",
                "outbound and return confirmed",
            )[data[2]]
            print(f"UDP to hub over {family}: {state}", flush=True)
        elif kind == b"F" and len(data) == 4:
            states = ("untested", "no reply observed", "received")
            print(
                f"UDP return from another port: {states[data[2]]}, another IP: {states[data[3]]}",
                flush=True,
            )
        else:
            return
        self.last[kind] = data
