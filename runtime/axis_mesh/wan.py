"""Optional dual-stack rendezvous and ciphertext relay for a signed small mesh."""

import asyncio
import datetime
import ipaddress
import secrets
import socket
import ssl
import struct
import time
from contextlib import AsyncExitStack

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import diagnostics, idle
from .providers import Observations, manage

PORT = 42421
ENDPOINT = struct.Struct("!4sH")
DOMAIN = b"axis-mesh-wan-v1"
PROBE = b"AXP1"
REPLY = b"AXR1"
HINT = b"AXH1"
# Signed on a retry only. The process IDs scope the counter to this pair.
OFFER = struct.Struct("!4s16sQ32s")
MAX_FRAME = 4096
PROBE_INTERVAL = 0.35
LEASE = 15


def addresses(values):
    ips = [ipaddress.ip_address(v) for v in values]
    if (
        not ips
        or len({ip.version for ip in ips}) != len(ips)
        or any(
            ip.is_unspecified
            or ip.is_loopback
            or ip.is_multicast
            or ip.is_link_local
            or ip.is_reserved
            or getattr(ip, "scope_id", None)
            for ip in ips
        )
    ):
        raise ValueError("use one reachable hub address per IP family")
    return ips


def make_cert(root, address):
    ips = addresses(address.split(","))
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)  # noqa: UP017
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "AXIS Mesh")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip) for ip in ips]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    with (root / "hub.key").open("xb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (root / "hub.pem").write_bytes(pem)
    print(pem.decode(), end="")


def server_ips(pem):
    cert = x509.load_pem_x509_certificate(pem.encode())
    if cert.public_bytes(serialization.Encoding.PEM).decode() != pem:
        raise ValueError("provide exactly one hub certificate")
    try:
        ips = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value.get_values_for_type(x509.IPAddress)
    except x509.ExtensionNotFound as exc:
        raise ValueError("hub certificate needs an IP address") from exc
    return {ip.version: str(ip) for ip in addresses(ips)}


def server_ip(pem):
    return next(iter(server_ips(pem).values()))


class Receiver(asyncio.DatagramProtocol):
    def __init__(self, owner):
        self.owner = owner

    def datagram_received(self, data, addr):
        self.owner.datagram_received(data, addr[:2])


async def open_udp(owner, addr):
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: Receiver(owner), local_addr=addr
    )
    return transport


def send(writer, data):
    if writer is None or writer.is_closing():
        return
    # Drop congested relay packets instead of accumulating unbounded buffers.
    if writer.transport.get_write_buffer_size() > 256 * 1024:
        if data[:1] != b"F":
            writer.close()
        return
    if 0 < len(data) <= MAX_FRAME:
        writer.write(struct.pack("!H", len(data)) + data)


async def read(reader):
    length = int.from_bytes(await reader.readexactly(2), "big")
    if not 0 < length <= MAX_FRAME:
        raise ValueError("invalid frame")
    return await reader.readexactly(length)


def pins(policy):
    return {
        bytes.fromhex(k): Ed25519PublicKey.from_public_bytes(bytes.fromhex(v))
        for k, v in policy.lan_keys
    }


class MappingCheck:
    """One authenticated control connection owns the pending return check."""

    def __init__(self, hub, key, writer):
        self.hub, self.key, self.writer = hub, key, writer
        self.observed = self.pending = self.published = None
        self.expires = self.retry = 0

    def withdraw(self):
        self.pending = None
        if self.published:
            for other, stream in self.hub.online.items():
                if other != self.key:
                    send(stream, b"W" + self.key)
            self.published = None

    def register(self, addr):
        if self.observed != addr:
            if (
                (self.observed and self.observed[0] != addr[0])
                or self.published == addr
                or (self.pending and self.pending[1] == addr)
            ):
                self.withdraw()
            self.observed = addr
            send(self.writer, b"I" + socket.inet_aton(addr[0]))
        self.expires = time.monotonic() + LEASE

    def tick(self):
        now = time.monotonic()
        if self.observed and now >= self.expires:
            self.observed = None
            self.withdraw()
        if self.pending and now >= self.retry:
            _, addr = self.pending
            self.withdraw()
            send(self.writer, b"D" + ENDPOINT.pack(socket.inet_aton(addr[0]), addr[1]))

    def request(self, addr):
        self.tick()
        if (
            not self.observed
            or addr[0] != self.observed[0]
            or addr[1] < 1024
            or addr == self.observed
        ):
            self.withdraw()
            return
        if (self.published and self.published != addr) or (
            self.pending and self.pending[1] != addr
        ):
            self.withdraw()
        now = time.monotonic()
        if now < self.retry:
            return
        self.retry = now + 5
        proof = secrets.token_bytes(32)
        self.pending = (proof, addr)
        # Use a fresh source port outside the registration tuple.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
            check.bind((self.hub.udp.get_extra_info("sockname")[0], 0))
            check.setblocking(False)
            check.sendto(b"AXMC" + proof, addr)

    def confirm(self, proof):
        self.tick()
        if self.pending and self.pending[0] == proof:
            _, addr = self.pending
            self.pending = None
            self.published = addr
            self.hub.publish(self.key, b"M", addr)


class Hub(asyncio.DatagramProtocol):
    def __init__(self, policy, check_udp=False, filter_ip=None):
        self.check_udp = check_udp or bool(filter_ip)
        self.filter_ip = filter_ip
        self.check_sources = []
        self.policy = policy
        self.keys = pins(policy)
        self.instances = {}
        self.online = {}
        self.tcp_members = set()
        self.idle = {}
        self.tokens = {}
        self.observed = {}
        self.ipv6_tokens = set()
        self.udp6 = None

    def connection_made(self, transport):
        self.udp = transport

    def datagram_received(self, data, addr):
        if len(data) == 36 and data.startswith(b"AXIS"):
            probe = self.idle.pop(data[4:], None)
            if probe:
                probe[0].start(addr, probe[1])
            return
        # A one-use cookie binds an authenticated stream to its UDP mapping.
        if len(data) != 32 or data not in self.tokens:
            return
        key, writer = self.tokens[data]
        v6 = data in self.ipv6_tokens
        if v6 != (":" in addr[0]) or self.online.get(key) != writer:
            return
        peer = writer.get_extra_info("peername")[0]
        if (":" in peer) == v6 and peer != addr[0]:
            return
        del self.tokens[data]
        self.ipv6_tokens.discard(data)
        challenge = secrets.token_bytes(32)
        slot = (key, b"V") if v6 else key
        self.observed[slot] = (challenge, addr, data)
        (self.udp6 if v6 else self.udp).sendto(challenge, addr)

    def clear(self, key):
        for slot in (key, (key, b"V")):
            self.observed.pop(slot, None)

    def publish(self, key, kind, addr):
        host, port = addr
        packed = ipaddress.ip_address(host).packed + port.to_bytes(2, "big")
        for other, stream in self.online.items():
            if key != other:
                send(stream, kind + key + packed)

    async def client(self, reader, writer):
        key = token = token6 = sampler = None
        try:
            challenge = secrets.token_bytes(32)
            send(writer, b"H" + challenge)
            auth = await asyncio.wait_for(read(reader), 5)
            if len(auth) != 113 or auth[:1] != b"A" or auth[1:33] not in self.keys:
                return
            key = auth[1:33]
            instance = auth[33:49]
            self.keys[key].verify(
                auth[49:], DOMAIN + self.policy.digest + challenge + key + instance
            )
            if key in self.online:
                # A superseded TLS path can no longer return close_notify after roaming.
                self.online[key].transport.abort()
            self.tcp_members.discard(key)
            self.online[key] = writer
            self.clear(key)
            send(writer, b"Y")
            measurement = None
            if self.check_udp:
                send(writer, diagnostics.offer(self.check_sources))
            for other, stream in self.online.items():
                if other != key:
                    send(stream, b"N" + key + instance)
                    send(writer, b"N" + other + self.instances[other])
            self.instances[key] = instance
            next_tcp = 0
            mapping = MappingCheck(self, key, writer)
            if self.check_udp and self.udp:
                sampler = idle.Sampler(self, mapping)
                send(writer, b"l")
            next_mapping = 0
            while self.online.get(key) == writer:
                data = await asyncio.wait_for(read(reader), 15)
                if self.online.get(key) != writer:
                    break
                if data == b"K":
                    if time.monotonic() < next_mapping:
                        continue
                    mapping.tick()
                    if measurement:
                        for report in measurement.report(self.tokens):
                            send(writer, report)
                    next_mapping = time.monotonic() + 0.5
                    if self.udp:
                        self.tokens.pop(token, None)
                        token = secrets.token_bytes(32)
                        self.tokens[token] = (key, writer)
                        if measurement:
                            measurement.start(b"E", token)
                        send(writer, b"K" + token)
                    if self.udp6:
                        self.tokens.pop(token6, None)
                        self.ipv6_tokens.discard(token6)
                        token6 = secrets.token_bytes(32)
                        self.ipv6_tokens.add(token6)
                        self.tokens[token6] = (key, writer)
                        if measurement:
                            measurement.start(b"V", token6)
                        send(writer, b"6" + token6)
                elif data[:1] == b"L" and len(data) == 2 and sampler and measurement:
                    reply = sampler.issue(data[1])
                    if reply:
                        send(writer, reply)
                elif data == b"Q" and self.check_udp:
                    if measurement is None:
                        measurement = diagnostics.Measurement(self.check_sources)
                elif data[:1] == b"J" and len(data) == 34 and measurement:
                    measurement.returned(data[1], data[2:])
                elif data[:1] == b"U" and len(data) == 33:
                    for kind, slot in (
                        (b"E", key),
                        (b"V", (key, b"V")),
                    ):
                        proof, addr, cookie = self.observed.get(
                            slot, (None, None, None)
                        )
                        if proof == data[1:]:
                            del self.observed[slot]
                            if kind == b"E":
                                mapping.register(addr)
                            if measurement:
                                measurement.confirm(kind, addr, cookie)
                            self.publish(key, kind, addr)
                            break
                    else:
                        mapping.confirm(data[1:])
                elif data[:1] == b"M" and len(data) == 7:
                    ip, port = ENDPOINT.unpack(data[1:])
                    mapping.request((socket.inet_ntoa(ip), port))
                elif data == b"T":
                    if time.monotonic() < next_tcp:
                        continue
                    next_tcp = time.monotonic() + 8
                    self.tcp_members.add(key)
                    for other in self.tcp_members - {key}:
                        peer = self.online[other]
                        if (
                            peer.get_extra_info("socket").family
                            != writer.get_extra_info("socket").family
                        ):
                            continue
                        for dst, source, identity in (
                            (peer, writer, key),
                            (writer, peer, other),
                        ):
                            host, port = source.get_extra_info("peername")[:2]
                            if port >= 1024:
                                send(
                                    dst,
                                    b"T"
                                    + identity
                                    + ipaddress.ip_address(host).packed
                                    + port.to_bytes(2, "big"),
                                )
                elif data[:1] == b"X" and 106 < len(data) <= 3805:
                    target = data[1:33]
                    if target != key:
                        send(self.online.get(target), b"X" + key + data[33:])
                elif data[:1] == b"F" and 33 < len(data) <= 2081:
                    target = data[1:33]
                    if target != key:
                        send(self.online.get(target), b"F" + key + data[33:])
                else:
                    break
        except (asyncio.TimeoutError, OSError, EOFError, ValueError, InvalidSignature):  # noqa: UP041
            pass
        finally:
            if sampler:
                sampler.close()
            self.tokens.pop(token, None)
            self.tokens.pop(token6, None)
            self.ipv6_tokens.discard(token6)
            if self.online.get(key) == writer:
                self.tcp_members.discard(key)
                del self.online[key]
                self.instances.pop(key, None)
                self.clear(key)
            writer.close()

    async def run(self, root):
        if (root / "hub.pem").read_text() != self.policy.hub:
            raise ValueError("hub certificate differs from signed policy")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(root / "hub.pem", root / "hub.key")
        self.udp = None
        async with AsyncExitStack() as stack:
            hosts = server_ips(self.policy.hub)
            if self.check_udp:
                if self.filter_ip:
                    addresses([self.filter_ip])
                self.check_sources = diagnostics.sources(
                    stack, hosts.get(4), self.filter_ip, PORT
                )
            for version, host in hosts.items():
                transport = await open_udp(self, (host, PORT))
                stack.callback(transport.close)
                if version == 4:
                    self.udp = transport
                else:
                    self.udp6 = transport
                server = await stack.enter_async_context(
                    await asyncio.start_server(
                        self.client, host, PORT, ssl=context, ssl_handshake_timeout=5
                    )
                )
                # Close the listener before aborting accepted sockets. Otherwise
                # Server.wait_closed can wait on an unreachable old TCP tuple.
                if hasattr(server, "abort_clients"):
                    stack.callback(server.abort_clients)
                stack.callback(server.close)
            print(f"Hub ready on TCP and UDP {PORT}", flush=True)
            await asyncio.Future()


class Link(asyncio.DatagramProtocol):
    """One stable loopback address per remote identity, across both routes."""

    def __init__(self, node, key, address, kind=b"E", parent=None):
        self.kind = kind
        self.primary = parent or self
        self.paths = {kind: self} if not parent else parent.paths
        self.active = None
        self.tcp = None
        self.dial = None
        self.rtt = None
        self.loss = 0.0
        self.sent_at = None
        self.node = node
        self.key = key
        self.address = address
        self.endpoint = None
        self.advertised = None
        self.pending = None
        self.sent = self.received = 0
        self.checked_until = 0
        self.deadline = 0
        self.expiry = 0
        self.last_used = time.monotonic()
        self.last_verified = None
        self.verified_mapping = None
        self.direct = False
        self.nonce = None
        self.instance = None
        self.misses = 0
        self.next_probe = 0
        self.probes = 0

    def connection_made(self, transport):
        self.tunnel = transport
        self.hint = "127.0.0.1:" + str(transport.get_extra_info("sockname")[1])

    def datagram_received(self, data, addr):
        path = self.active
        if path:
            path.last_used = time.monotonic()
            if path.next_probe > path.last_used:
                path.next_probe = 0
            path.socket.sendto(data, path.endpoint)
        else:
            if self.tcp:
                send(self.tcp, b"F" + data)
            elif not self.node.alternate or not self.node.alternate.transmit(
                self, data
            ):
                send(self.node.writer, b"F" + self.key + data)

    @property
    def socket(self):
        return self.node.udp6 if self.kind == b"V" else self.node.udp

    def path(self, kind):
        if kind not in self.paths:
            child = Link(self.node, self.key, self.address, kind, self)
            child.tunnel = self.tunnel
            child.instance = self.instance
            self.paths[kind] = child
        return self.paths[kind]

    def score(self):
        return (self.rtt or PROBE_INTERVAL) + self.loss * PROBE_INTERVAL

    def mode(self, direct):
        self.direct = direct
        owner = self.primary
        old = owner.active
        best = min(
            (p for p in self.paths.values() if p.direct),
            key=lambda p: p.score(),
            default=None,
        )
        if best is old:
            return
        if (
            old
            and old.direct
            and best
            and old.score() - best.score() < max(0.005, old.score() * 0.2)
        ):
            return
        owner.active = best
        if best:
            label = {b"E": "IPv4", b"V": "IPv6", b"M": "mapped"}[best.kind]
            print(
                self.address,
                label,
                round((best.rtt or 0) * 1000, 2),
                "ms",
                round(best.loss * 100, 1),
                "% probe loss direct",
                flush=True,
            )
        else:
            print(
                self.address,
                "TCP direct"
                if owner.tcp
                else "relay"
                if self.node.writer
                else "waiting",
                flush=True,
            )

    def advertise(self, endpoint):
        self.expiry = time.monotonic() + LEASE
        if endpoint == self.advertised and self.endpoint:
            return
        self.loss = 0.0
        self.rtt = self.sent_at = None
        self.advertised = endpoint
        self.endpoint = endpoint
        self.pending = self.nonce = None
        self.misses = self.next_probe = 0
        self.mode(False)

    def withdraw_mapping(self):
        self.verified_mapping = None
        old = self.paths.pop(b"M", None)
        if old:
            old.endpoint = old.pending = old.nonce = None
            old.mode(False)
            print(self.address, "mapped path withdrawn", flush=True)

    def check(self, data, addr):
        if getattr(self.node, "cost", None):
            self.node.cost.record(data)
        self.socket.sendto(data, addr)

    def probe(self):
        if self.sent_at is not None:
            self.loss = 0.8 * self.loss + 0.2
        self.sent_at = time.monotonic()
        self.nonce = secrets.token_bytes(32)
        if self.instance and self.misses % 2 == 0:
            self.sent += 1
            body = OFFER.pack(HINT, self.node.instance, self.sent, self.nonce)
            proof = DOMAIN + self.node.policy.digest + self.instance + body
            return body + self.node.private.sign(proof)
        return PROBE + self.nonce

    def consider(self, data, addr):
        # A different source port is a hint only. Never move traffic on
        # a signed announcement alone, even if the IP already matches.
        if (
            not self.instance
            or not self.endpoint
            or addr[0] != self.endpoint[0]
            or not addr[1]
        ):
            return
        _, instance, seq, nonce = OFFER.unpack_from(data)
        now = time.monotonic()
        if (
            instance != self.instance
            or seq <= self.received
            or now < self.checked_until
            or now >= self.expiry
            or (self.direct and addr != self.endpoint)
        ):
            return
        self.checked_until = now + PROBE_INTERVAL
        try:
            self.node.keys[self.key].verify(
                data[-64:],
                DOMAIN + self.node.policy.digest + self.node.instance + data[:-64],
            )
        except InvalidSignature:
            return
        self.received = seq
        if addr == self.endpoint:
            self.receive(PROBE + nonce)
        else:
            fresh = secrets.token_bytes(32)
            self.pending = (addr, fresh, now + 3 * PROBE_INTERVAL)
            self.check(PROBE + fresh, addr)

    def receive(self, data, addr=None):
        alternate = addr is not None and addr != self.endpoint
        challenge = self.nonce
        if alternate:
            if (
                not self.pending
                or addr != self.pending[0]
                or self.direct
                or time.monotonic() >= min(self.expiry, self.pending[2])
                or not data.startswith(REPLY)
            ):
                return
            challenge = self.pending[1]

        if data.startswith(PROBE) and len(data) == 36:
            if self.probes < 3:
                self.probes += 1
                msg = DOMAIN + self.node.policy.digest + self.key + data[4:]
                self.check(
                    REPLY + data[4:] + self.node.private.sign(msg), self.endpoint
                )
        elif data.startswith(REPLY) and len(data) == 100 and data[4:36] == challenge:
            try:
                self.node.keys[self.key].verify(
                    data[36:],
                    DOMAIN + self.node.policy.digest + self.node.local + challenge,
                )
            except InvalidSignature:
                return
            if alternate:
                self.endpoint = addr
                print(self.address, "verified peer-reflexive port", flush=True)
            if self.sent_at is not None and not alternate:
                sample = time.monotonic() - self.sent_at
                self.rtt = (
                    sample if self.rtt is None else 0.75 * self.rtt + 0.25 * sample
                )
                self.loss *= 0.8
            self.sent_at = None
            self.pending = None
            self.nonce = None
            self.misses = 0
            self.next_probe = 0
            now = time.monotonic()
            period = getattr(self.node, "idle_period", 0)
            if self.kind != b"V" and period and now - self.last_used > 5:
                self.next_probe = now + period
            self.deadline = max(now, self.next_probe) + 3 * PROBE_INTERVAL
            self.expiry = time.monotonic() + LEASE
            if self.last_verified and self.last_verified != self.endpoint:
                print(self.address, "verified endpoint change", flush=True)
            if (
                self.endpoint
                and self.endpoint != self.last_verified
                and self.endpoint[0] == getattr(self.node, "outer", None)
            ):
                print(self.address, "verified shared external address", flush=True)
            self.last_verified = self.endpoint
            self.mode(True)
        elif data.startswith(b"AXMH"):
            if self.node.alternate:
                self.node.alternate.hop(self, data[4:])
        elif not data.startswith((PROBE, REPLY, HINT)) and 0 < len(data) <= 2048:
            self.last_used = time.monotonic()
            self.tunnel.sendto(data)


async def simultaneous(link, bind, endpoint):
    # Both participants connect from their own control port. No listener.
    node = link.node
    sock = socket.socket(
        socket.AF_INET6 if ":" in endpoint[0] else socket.AF_INET, socket.SOCK_STREAM
    )
    writer = None
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setblocking(False)
        sock.bind(bind)
        await asyncio.wait_for(
            asyncio.get_running_loop().sock_connect(sock, endpoint), 3
        )
        reader, writer = await asyncio.open_connection(sock=sock)
        nonce = secrets.token_bytes(32)
        send(writer, nonce)
        remote = await asyncio.wait_for(read(reader), 3)
        if len(remote) != 32:
            return
        domain = DOMAIN + b"/tcp" + node.policy.digest
        send(writer, node.private.sign(domain + node.local + link.key + nonce + remote))
        signature = await asyncio.wait_for(read(reader), 3)
        node.keys[link.key].verify(
            signature, domain + link.key + node.local + remote + nonce
        )
        link.tcp = writer
        if not link.active:
            print(link.address, "TCP direct", flush=True)
        while True:
            frame = await asyncio.wait_for(read(reader), 3)
            if frame == b"K":
                continue
            if frame[:1] != b"F" or not 1 < len(frame) <= 2049:
                return
            link.tunnel.sendto(frame[1:])
    except (OSError, EOFError, ValueError, InvalidSignature, asyncio.TimeoutError):  # noqa: UP041
        pass
    finally:
        if writer:
            writer.close()
            if link.tcp is writer:
                link.tcp = None
                if not link.active:
                    print(
                        link.address, "relay" if node.writer else "waiting", flush=True
                    )
        else:
            sock.close()


class Node(asyncio.DatagramProtocol):
    def __init__(
        self,
        store,
        policy,
        local,
        root,
        device,
        stun=(),
        mapping=None,
        tcp=False,
        lease=120,
        check_udp=False,
        options=None,
    ):
        self.relay_only = bool(options and options.relay_only)
        self.idle_test = bool(options and options.idle_test)
        self.idle_period = 0
        self.cost = idle.Cost() if check_udp or self.idle_test else None
        self.check_udp = check_udp or self.idle_test
        self.diagnostics = None
        self.lease_seconds = lease
        self.tcp_enabled = tcp
        self.store = store
        self.policy = policy
        self.local = bytes.fromhex(local)
        self.keys = pins(policy)
        self.device = device
        self.private = serialization.load_ssh_private_key(
            (root / "lan").read_bytes(), None
        )
        if (
            self.private.public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            .hex()
            != dict(policy.lan_keys)[local]
        ):
            raise ValueError("local discovery key differs from the signed card")
        self.servers = server_ips(policy.hub)
        self.hub = (self.servers.get(4), PORT)
        self.hub6 = (self.servers.get(6), PORT)
        self.udp6 = None
        self.observations = Observations(stun)
        self.mapping_kind = mapping
        self.mapping = self.reflexive = None
        self.outer = self.last_extra = self.mismatch = None
        self.repair = asyncio.Event()
        self.instance = secrets.token_bytes(16)
        self.writer = None
        self.links = {
            bytes.fromhex(k): Link(self, bytes.fromhex(k), v[0].split("/")[0])
            for k, v in policy.peers(local).items()
        }
        self.alternate = None
        if options and (
            options.ice_net
            or options.turn_file
            or options.derp
            or options.share_relay
            or options.via
        ):
            from .alternate import Alternate

            self.alternate = Alternate(self, options)

    def connection_made(self, transport):
        self.udp = transport

    def datagram_received(self, data, addr):
        if getattr(self, "diagnostics", None) and data.startswith(diagnostics.MARK):
            response = self.diagnostics.response(data, addr)
            if response:
                send(self.writer, response)
                return
        if len(data) == 36 and data.startswith(b"AXMC") and addr[0] == self.hub[0]:
            send(self.writer, b"U" + data[4:])
            return
        if addr == self.hub or addr == getattr(self, "hub6", None):
            if len(data) == 32:
                send(self.writer, b"U" + data)
            return
        if getattr(self, "observations", None) and self.observations.receive(
            data, addr
        ):
            return
        if data.startswith(HINT):
            if len(data) == OFFER.size + 64:
                for link in self.links.values():
                    if link.instance == data[4:20]:
                        if any(
                            other is not link
                            and any(p.endpoint == addr for p in other.paths.values())
                            for other in self.links.values()
                        ):
                            return
                        # Prefer an exact match over a new source port.
                        for path in sorted(
                            link.paths.values(), key=lambda p: p.endpoint != addr
                        ):
                            if path.endpoint and path.endpoint[0] == addr[0]:
                                path.consider(data, addr)
                                return
            return
        for link in self.links.values():
            for path in link.paths.values():
                if addr == path.endpoint:
                    path.receive(data, addr)
                    return
        if data.startswith(REPLY):
            for link in self.links.values():
                for path in link.paths.values():
                    if path.pending and path.pending[0] == addr:
                        path.receive(data, addr)
                        return

    def candidate(self):
        mismatch = self.mapping and self.outer and self.mapping[0] != self.outer
        if mismatch and not self.mismatch:
            print(
                "Gateway and hub addresses differ. Possible upstream NAT. Skipping inner mapping.",
                flush=True,
            )
        self.mismatch = mismatch
        for addr in (self.mapping, self.reflexive):
            if addr and addr[0] == self.outer and addr[1] >= 1024:
                return addr
        return None

    async def maintain(self, proc):
        next_tcp = 0
        refresh = 0
        while proc.poll() is None:
            for link in (
                p for owner in self.links.values() for p in owner.paths.values()
            ):
                if link.endpoint:
                    if time.monotonic() >= link.deadline:
                        link.mode(False)
                    if time.monotonic() >= link.expiry:
                        link.endpoint = None
                        continue
                    link.probes = 0
                    if time.monotonic() < link.next_probe:
                        continue
                    link.misses += 1
                    if link.misses >= 10:
                        link.next_probe = time.monotonic() + 5
                    link.check(link.probe(), link.endpoint)
            if time.monotonic() >= refresh:
                if self.cost:
                    self.cost.report()
                send(self.writer, b"K")
                if self.tcp_enabled:
                    for peer in self.links.values():
                        send(peer.tcp, b"K")
                    if time.monotonic() >= next_tcp:
                        send(self.writer, b"T")
                        next_tcp = time.monotonic() + 10
                if self.alternate:
                    self.alternate.refresh()
                extra = self.candidate()
                if self.last_extra and not extra:
                    send(self.writer, b"M" + bytes(ENDPOINT.size))
                self.last_extra = extra
                if extra:
                    send(
                        self.writer,
                        b"M" + ENDPOINT.pack(socket.inet_aton(extra[0]), extra[1]),
                    )
                refresh = time.monotonic() + 1
            await asyncio.sleep(PROBE_INTERVAL)
        raise RuntimeError("AXIS exited unexpectedly")

    async def connect(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cadata=self.policy.hub)
        while True:
            writer = idle_job = None
            can_sample = False
            self.idle_reply = asyncio.Queue(1)
            try:
                reader, writer = await race_connect(ctx, self.servers.values())
                hello = await asyncio.wait_for(read(reader), 5)
                if len(hello) != 33 or hello[:1] != b"H":
                    raise ValueError("invalid hub greeting")
                proof = self.private.sign(
                    DOMAIN + self.policy.digest + hello[1:] + self.local + self.instance
                )
                send(writer, b"A" + self.local + self.instance + proof)
                if await asyncio.wait_for(read(reader), 5) != b"Y":
                    raise ValueError("hub refused membership")
                if self.tcp_enabled:
                    writer.get_extra_info("socket").setsockopt(
                        socket.SOL_SOCKET, socket.SO_REUSEADDR, 1
                    )
                self.writer = writer
                print("Hub connected", flush=True)
                if self.tcp_enabled:
                    send(writer, b"T")
                send(writer, b"K")
                awaiting_checks = self.check_udp
                while True:
                    data = await asyncio.wait_for(read(reader), 8)
                    if awaiting_checks and data[:1] in (b"K", b"6"):
                        awaiting_checks = False
                        if not self.diagnostics:
                            print("UDP diagnostics unavailable on this hub", flush=True)
                    if data[:1] == b"K" and len(data) == 33:
                        if not self.relay_only:
                            self.udp.sendto(data[1:], self.hub)
                        continue
                    if data[:1] == b"6" and len(data) == 33:
                        if self.udp6 and not self.relay_only:
                            self.udp6.sendto(data[1:], self.hub6)
                        continue
                    if data[:1] == b"Z":
                        if self.check_udp and not self.diagnostics:
                            check = diagnostics.Diagnostics()
                            if check.configure(data, self.hub):
                                self.diagnostics = check
                                send(writer, b"Q")
                        continue
                    if data[:1] == b"R" and self.diagnostics:
                        self.diagnostics.display(data)
                        continue
                    if data == b"l":
                        can_sample = True
                        continue
                    if (
                        data[:1] == b"L"
                        and len(data) == 34
                        and idle_job
                        and self.idle_reply.empty()
                    ):
                        self.idle_reply.put_nowait(data)
                        continue
                    if data[:1] == b"I" and len(data) == 5:
                        if (
                            self.idle_test
                            and can_sample
                            and self.diagnostics
                            and idle_job is None
                        ):
                            idle_job = asyncio.create_task(
                                idle.measure(self, writer, send)
                            )
                        self.outer = socket.inet_ntoa(data[1:])
                        continue
                    if data[:1] == b"D" and len(data) == 7:
                        ip, port = ENDPOINT.unpack(data[1:])
                        if self.mapping == (socket.inet_ntoa(ip), port):
                            self.repair.set()
                        continue
                    link = self.links.get(data[1:33])
                    if link is None:
                        continue
                    if data[:1] == b"X" and self.alternate:
                        self.alternate.receive(link, data[33:])
                    elif data[:1] == b"F" and 33 < len(data) <= 2081:
                        if self.alternate and link not in self.alternate.demand:
                            self.alternate.demand.add(link)
                            self.alternate.sent.pop(link, None)
                        link.tunnel.sendto(data[33:])
                    elif data[:1] == b"W" and len(data) == 33:
                        link.withdraw_mapping()
                    elif data[:1] == b"N" and len(data) == 49:
                        if link.instance != data[33:]:
                            if link.instance:
                                self.device.edit(link.key.hex())
                                self.sync()
                            if link.dial:
                                link.dial.cancel()
                            if self.alternate:
                                self.alternate.reset(link)
                            link.paths.clear()
                            link.paths[b"E"] = link
                            link.active = None
                            link.instance = data[33:]
                            link.endpoint = link.advertised = link.pending = None
                            link.last_verified = None
                            link.verified_mapping = None
                            link.received = 0
                            link.checked_until = 0
                            link.mode(False)
                            print(link.address, "available via relay", flush=True)
                    elif (
                        data[:1] == b"T" and self.tcp_enabled and len(data) in (39, 51)
                    ):
                        if link.dial and not link.dial.done():
                            continue
                        host = ipaddress.ip_address(data[33:-2])
                        port = int.from_bytes(data[-2:], "big")
                        if (
                            port < 1024
                            or host.is_loopback
                            or host.is_link_local
                            or host.is_unspecified
                            or host.is_multicast
                            or host.is_reserved
                        ):
                            continue
                        link.dial = asyncio.create_task(
                            simultaneous(
                                link,
                                writer.get_extra_info("sockname"),
                                (str(host), port),
                            )
                        )
                    elif data[:1] in (b"E", b"V", b"M"):
                        if self.relay_only:
                            continue
                        kind = data[:1]
                        if len(data) != (51 if kind == b"V" else 39) or (
                            kind == b"V" and not self.udp6
                        ):
                            continue
                        candidate = ipaddress.ip_address(data[33:-2])
                        port = int.from_bytes(data[-2:], "big")
                        if (
                            not port
                            or candidate.is_multicast
                            or candidate.is_unspecified
                            or candidate.is_loopback
                            or candidate.is_link_local
                            or candidate.is_reserved
                        ):
                            continue
                        endpoint = str(candidate), port
                        if kind == b"M" and endpoint != link.verified_mapping:
                            link.verified_mapping = endpoint
                            print(link.address, "hub confirmed mapping", flush=True)
                        if kind != b"E" and endpoint == link.endpoint:
                            continue
                        link.path(kind).advertise(endpoint)
            except (asyncio.TimeoutError, OSError, EOFError) as exc:  # noqa: UP041
                print("Hub unavailable, retrying", str(exc), flush=True)
            finally:
                self.writer = None
                if idle_job:
                    idle_job.cancel()
                    await asyncio.gather(idle_job, return_exceptions=True)
                self.idle_period = 0
                self.diagnostics = None
                self.outer = self.last_extra = None
                if writer:
                    writer.close()
            await asyncio.sleep(2)

    def sync(self):
        self.device.sync(
            self.store,
            self.local.hex(),
            {k.hex(): v.hint for k, v in self.links.items()},
        )

    async def run(self, proc):
        loop = asyncio.get_running_loop()
        transports = []
        tasks = []
        try:
            for link in self.links.values():
                t, _ = await loop.create_datagram_endpoint(
                    lambda item=link: item,
                    remote_addr=("127.0.0.1", self.device.listen_port),
                )
                transports.append(t)
            t, _ = await loop.create_datagram_endpoint(
                lambda: self, local_addr=("0.0.0.0", 0)
            )
            transports.append(t)
            if 6 in self.servers and socket.has_ipv6:
                try:
                    self.udp6 = await open_udp(self, ("::", 0))
                    transports.append(self.udp6)
                except OSError:
                    if 4 not in self.servers:
                        raise
                    print("IPv6 unavailable, using IPv4", flush=True)
            self.sync()
            tasks = [
                asyncio.create_task(self.maintain(proc)),
                asyncio.create_task(self.connect()),
            ]
            if self.alternate and self.alternate.networks:
                tasks.append(asyncio.create_task(self.alternate.watch()))
            if self.alternate and self.alternate.relay:
                tasks.append(asyncio.create_task(self.alternate.relay.run()))
            if self.observations.servers:
                tasks.append(asyncio.create_task(self.observations.run(self)))
            if self.mapping_kind:
                tasks.append(
                    asyncio.create_task(
                        manage(self, self.mapping_kind, self.lease_seconds)
                    )
                )
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            if self.alternate:
                tasks.extend(self.alternate.jobs)
            tasks.extend(link.dial for link in self.links.values() if link.dial)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            if self.cost:
                self.cost.report(True)
            for t in transports:
                t.close()


async def race_connect(ctx, hosts):
    async def dial(host):
        return await asyncio.wait_for(
            asyncio.open_connection(host, PORT, ssl=ctx, server_hostname=host), 6
        )

    jobs = [asyncio.create_task(dial(host)) for host in hosts]
    selected = None
    try:
        for job in asyncio.as_completed(jobs):
            try:
                selected = await job
                return selected
            except (OSError, asyncio.TimeoutError):  # noqa: UP041
                continue
        raise OSError("no hub address reachable")
    finally:
        for job in jobs:
            job.cancel()
        for result in await asyncio.gather(*jobs, return_exceptions=True):
            if isinstance(result, tuple) and result is not selected:
                result[1].close()
