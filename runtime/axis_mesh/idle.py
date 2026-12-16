"""Idle lifetime samples use disposable sockets, never the live data path."""

import asyncio
import secrets
import socket
import time

DELAYS = (5, 15, 30, 60, 120)


class Sampler:
    def __init__(self, hub, mapping):
        self.hub = hub
        self.mapping = mapping
        self.token = self.timer = None
        self.after = 0

    def issue(self, delay):
        if (
            delay not in DELAYS
            or not self.mapping.observed
            or time.monotonic() < self.after
        ):
            return None
        self.close()
        self.after = time.monotonic() + delay
        self.token = secrets.token_bytes(32)
        self.hub.idle[self.token] = (self, delay)
        return b"L" + bytes([delay]) + self.token

    def start(self, addr, delay):
        observed = self.mapping.observed
        if not observed or addr[0] != observed[0] or addr[1] < 1024 or addr == observed:
            return
        self.hub.udp.sendto(b"AXIB" + self.token, addr)
        self.timer = asyncio.get_running_loop().call_later(delay, self.finish, addr)

    def finish(self, addr):
        if self.mapping.observed and addr[0] == self.mapping.observed[0]:
            self.hub.udp.sendto(b"AXIE" + self.token, addr)

    def close(self):
        self.hub.idle.pop(self.token, None)
        if self.timer:
            self.timer.cancel()


async def sample(hub, delay, token):
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        sock.connect(hub)
        sock.send(b"AXIS" + token)
        try:
            first = await asyncio.wait_for(loop.sock_recv(sock, 128), 3)
        except asyncio.TimeoutError:  # noqa: UP041
            return None
        if first != b"AXIB" + token:
            return None
        started = loop.time()
        try:
            last = await asyncio.wait_for(loop.sock_recv(sock, 128), delay + 3)
        except asyncio.TimeoutError:  # noqa: UP041
            return False
        if last == b"AXIE" + token and loop.time() - started >= delay - 1:
            return True
        return None


async def measure(node, writer, send):
    for delay in DELAYS:
        send(writer, b"L" + bytes([delay]))
        try:
            reply = await asyncio.wait_for(node.idle_reply.get(), 5)
            if reply[1] != delay:
                return
            result = await sample(node.hub, delay, reply[2:])
        except (OSError, asyncio.TimeoutError):  # noqa: UP041
            result = None
        if result is not True:
            print(
                "Idle UDP",
                delay,
                "s",
                "unconfirmed" if result is None else "return not seen",
                flush=True,
            )
            return
        node.idle_period = min(5, delay / 4)
        print(
            "Idle UDP survived",
            delay,
            "s, idle check interval",
            node.idle_period,
            "s",
            flush=True,
        )


class Cost:
    def __init__(self):
        self.start = time.monotonic()
        self.count = self.size = 0

    def record(self, data):
        self.count += 1
        self.size += len(data)

    def report(self, final=False):
        elapsed = time.monotonic() - self.start
        if elapsed >= 3600 or (final and elapsed > 0 and self.count):
            print(
                "UDP path checks sent",
                self.count,
                "packets",
                self.size,
                "payload bytes over",
                round(elapsed, 2),
                "s",
                "hourly equivalent",
                round(3600 * self.count / elapsed),
                "packets",
                round(3600 * self.size / elapsed),
                "bytes",
                flush=True,
            )
            self.__init__()
