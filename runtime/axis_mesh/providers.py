"""Optional WAN observations and short-lived gateway leases."""

import asyncio
import ipaddress
import json
import secrets
import socket
import struct
import subprocess
from itertools import combinations

COOKIE = 0x2112A442
HEADER = struct.Struct("!HHI12s")


def observer(value):
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdecimal() or not 0 < int(port) <= 65535:
        raise ValueError("use an IPv4 STUN server and port")
    addr = ipaddress.IPv4Address(host)
    if addr.is_multicast or addr.is_unspecified or addr.is_reserved or addr.is_loopback:
        raise ValueError("use a unicast STUN address")
    return str(addr), int(port)


def mapped(data, transaction):
    if len(data) < HEADER.size:
        return None
    tag, length, cookie, token = HEADER.unpack_from(data)
    if (
        (tag, cookie, token) != (0x101, COOKIE, transaction)
        or length != len(data) - 20
        or length % 4
    ):
        return None
    offset = 20
    result = None
    while offset < len(data):
        kind, n = struct.unpack_from("!HH", data, offset)
        offset += 4
        if offset + n > len(data):
            return None
        if kind == 0x20:
            if n != 8 or result is not None:
                return None
            family, port, ip = struct.unpack_from("!HHI", data, offset)
            port ^= COOKIE >> 16
            if family != 1 or not port:
                return None
            result = (str(ipaddress.IPv4Address(ip ^ COOKIE)), port)
        offset += (n + 3) & ~3
    return result


def compare(results, index):
    pairs = [
        a == b
        for (left, a), (right, b) in combinations(results.items(), 2)
        if left[index] != right[index] and left[1 - index] == right[1 - index]
    ]
    return "unknown" if not pairs else "stable" if all(pairs) else "changed"


class Observations:
    def __init__(self, servers):
        self.servers = tuple(dict.fromkeys(servers))
        if len(self.servers) > 4:
            raise ValueError("use at most four STUN observers")
        self.pending = {}
        self.results = {}

    def receive(self, data, addr):
        token = self.pending.get(addr)
        if token is None or len(data) < 20 or data[4:8] != COOKIE.to_bytes(4, "big"):
            return False
        value = mapped(data, token)
        if value:
            self.results[addr] = value
            self.pending.pop(addr)
        return True

    async def run(self, node):
        while True:
            self.results.clear()
            self.pending = {s: secrets.token_bytes(12) for s in self.servers}
            for wait in (0.5, 1, 2):
                for server, token in self.pending.items():
                    node.udp.sendto(HEADER.pack(1, 0, COOKIE, token), server)
                await asyncio.sleep(wait)
                if not self.pending:
                    break
            self.pending.clear()
            values = list(dict.fromkeys(self.results.values()))
            print(
                "STUN",
                len(self.results),
                "responses,",
                len(self.servers) - len(self.results),
                "missing,",
                len(values),
                "distinct mappings,",
                f"address {compare(self.results, 0)}, port {compare(self.results, 1)}",
                flush=True,
            )
            # Never direct a peer to an arbitrary address supplied by an observer.
            # The hub independently verifies the candidate on the observed IP.
            node.reflexive = values[0] if len(values) == 1 else None
            await asyncio.sleep(30)


def gateway():
    routes = json.loads(
        subprocess.check_output(
            ["ip", "-j", "-4", "route", "show", "default"], timeout=3
        )
    )
    if len(routes) != 1 or "gateway" not in routes[0]:
        raise ValueError("mapping requires a single IPv4 gateway")
    route = routes[0]
    addr = ipaddress.IPv4Address(route["gateway"])
    if not addr.is_private or addr.is_loopback or addr.is_unspecified:
        raise ValueError("mapping requires a private gateway")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((str(addr), 5351))
        return str(addr), s.getsockname()[0]


def request(router, packet):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((router, 5351))
        sock.settimeout(1)
        sock.send(packet)
        return sock.recv(1100)


class Lease:
    def __init__(self, kind, port):
        self.kind = kind
        self.port = port
        self.nonce = secrets.token_bytes(12)
        self.external = None
        self.router, self.source = gateway()
        self.igd = None

    def update(self, seconds):
        if gateway() != (self.router, self.source):
            raise ValueError("gateway changed")
        suggested = self.external[1] if self.external else self.port
        if self.kind == "pcp":
            prefix = b"\0" * 10 + b"\xff\xff"
            client = prefix + socket.inet_aton(self.source)
            addr = (
                prefix + socket.inet_aton(self.external[0])
                if self.external
                else bytes(16)
            )
            body = struct.pack(
                "!BBHI16s12sB3xHH16s",
                2,
                1,
                0,
                seconds,
                client,
                self.nonce,
                17,
                self.port,
                suggested,
                addr,
            )
            reply = request(self.router, body)
            if (
                len(reply) < 60
                or reply[:4] != b"\x02\x81\0\0"
                or reply[24:42] != body[24:42]
                or reply[44:56] != prefix
            ):
                raise ValueError("invalid PCP MAP response")
            assigned = (
                socket.inet_ntoa(reply[56:60]),
                int.from_bytes(reply[42:44], "big"),
            )
            lifetime = int.from_bytes(reply[4:8], "big")
        elif self.kind == "pmp":
            public = request(self.router, bytes(2))
            if len(public) != 12 or public[:4] != b"\0\x80\0\0":
                raise ValueError("invalid NAT-PMP address")
            body = struct.pack(
                "!BBHHHI", 0, 1, 0, self.port, suggested if seconds else 0, seconds
            )
            reply = request(self.router, body)
            if (
                len(reply) != 16
                or reply[:4] != b"\0\x81\0\0"
                or reply[8:10] != body[4:6]
            ):
                raise ValueError("invalid NAT-PMP lease")
            assigned = socket.inet_ntoa(public[8:]), int.from_bytes(reply[10:12], "big")
            lifetime = int.from_bytes(reply[12:16], "big")
        else:
            try:
                return self.upnp(seconds)
            except Exception as exc:  # miniupnpc exposes generic errors
                raise RuntimeError(f"UPnP failed ({exc})") from exc
        if seconds and (not lifetime or not assigned[1]):
            raise ValueError("empty gateway lease")
        self.external = assigned if seconds else None
        return lifetime

    def upnp(self, seconds):
        import miniupnpc

        if self.igd is None:
            self.igd = miniupnpc.UPnP()
            self.igd.discoverdelay = 500
            self.igd.discover()
            self.igd.selectigd()
        igd = self.igd
        if igd.lanaddr != self.source:
            raise ValueError("unexpected IGD interface")
        previous = igd.getspecificportmapping(self.port, "UDP")
        if previous and (
            not self.external or tuple(previous[:2]) != (self.source, self.port)
        ):
            raise ValueError("gateway port already in use")
        if not seconds:
            if previous:
                igd.deleteportmapping(self.port, "UDP")
            self.external = None
            return 0
        address = igd.externalipaddress()
        if not igd.addportmapping(
            self.port, "UDP", self.source, self.port, "AXIS Mesh", "", seconds
        ):
            raise ValueError("gateway refused lease")
        self.external = address, self.port
        return seconds


async def change(lease, seconds):
    # A cancelled to_thread operation can still open a port. Finish the
    # operation before the manager decides whether it needs to release it.
    pending = asyncio.create_task(asyncio.to_thread(lease.update, seconds))
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        await asyncio.gather(pending, return_exceptions=True)
        raise


async def manage(node, kind, seconds):
    port = node.udp.get_extra_info("sockname")[1]
    methods = ["pcp", "pmp", "upnp"] if kind == "auto" else [kind]
    current = 0
    while True:
        method = methods[current]
        lease = None
        try:
            lease = await asyncio.to_thread(Lease, method, port)
            early = False
            node.repair.clear()
            while True:
                lifetime = await change(lease, seconds)
                node.mapping = lease.external
                print(
                    method,
                    "lease obtained for",
                    lifetime,
                    "seconds, awaiting external validation",
                    flush=True,
                )
                interval = min(seconds, lifetime) / 2
                # Permit one early refresh per normal renewal cycle.
                if early:
                    await asyncio.sleep(interval)
                    node.repair.clear()
                    early = False
                else:
                    try:
                        await asyncio.wait_for(node.repair.wait(), interval)
                    except asyncio.TimeoutError:  # noqa: UP041
                        continue
                    node.repair.clear()
                    early = True
                    print(
                        "External mapping check failed. Refreshing lease.", flush=True
                    )
        except (
            OSError,
            ValueError,
            ImportError,
            RuntimeError,
            subprocess.SubprocessError,
        ) as exc:
            print(method, "mapping unavailable.", exc, flush=True)
        finally:
            node.mapping = None
            if lease and lease.external:
                try:
                    await asyncio.to_thread(lease.update, 0)
                except (
                    OSError,
                    ValueError,
                    RuntimeError,
                    subprocess.SubprocessError,
                ) as exc:
                    print("Lease release failed.", exc, flush=True)
        current = (current + 1) % len(methods)
        if not current:
            await asyncio.sleep(15)
