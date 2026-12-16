"""Bounded Linux LAN bootstrap. Only authorized members may supply hints."""

import ipaddress
import json
import os
import secrets
import socket
import struct
import subprocess
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Signed role, exact snapshot, sender, source IPv4, AXIS port and challenge.
FRAME = struct.Struct("!8sc32s32s4sH32s")
MAGIC = b"AXISLAN1"
SIZE = FRAME.size + 64


class Identity:
    def __init__(self, snapshot, local, private):
        self.keys = {bytes.fromhex(value): key for key, value in snapshot.lan_keys}
        self.private = private
        self.public = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        if self.keys.get(self.public) != local or len(snapshot.digest) != 32:
            raise ValueError("LAN key missing or mismatched in signed membership")
        self.digest = snapshot.digest

    def sign(self, role, address, port, challenge, instance=b""):
        body = FRAME.pack(
            MAGIC, role, self.digest, self.public, address.packed, port, challenge
        )
        body += instance
        return body + self.private.sign(body)

    def verify(self, data, source, role, challenge=None):
        if len(data) != SIZE + (16 if role == b"B" else 0):
            return None
        magic, kind, digest, key, ip, port, nonce = FRAME.unpack_from(data)
        if (
            magic != MAGIC
            or kind != role
            or digest != self.digest
            or key not in self.keys
            or key == self.public
            or not port
            or ip != source.packed
            or (challenge is not None and nonce != challenge)
        ):
            return None
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(data[-64:], data[:-64])
        except (InvalidSignature, ValueError):
            return None
        return self.keys[key], f"{source}:{port}", nonce


def exchange(snapshot, local, key_path, interface, port, listen, instance=None):
    private = serialization.load_ssh_private_key(key_path.read_bytes(), password=None)
    if not isinstance(private, Ed25519PrivateKey):
        raise TypeError("expected an OpenSSH Ed25519 LAN key")
    identity = Identity(snapshot, local, private)
    rows = json.loads(
        subprocess.check_output(
            ["ip", "-j", "-4", "addr", "show", "dev", interface], timeout=5
        )
    )
    addresses = [
        ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}")
        for row in rows
        for a in row["addr_info"]
        if a["scope"] != "host"
    ]
    if not addresses:
        raise OSError("LAN has no IPv4 address")
    if len(addresses) != 1 or not 0 < listen <= 65535:
        raise ValueError("LAN requires one IPv4 address and a fixed AXIS listen port")
    addr = addresses[0]
    nonce = secrets.token_bytes(32)
    if instance is not None and len(instance) != 16:
        raise ValueError("invalid process identifier")
    query = identity.sign(b"D" if instance else b"Q", addr.ip, listen, nonce)
    attempts = 1 if instance else 3
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(
            socket.SOL_SOCKET, socket.SO_BINDTODEVICE, os.fsencode(interface) + b"\0"
        )
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        sock.bind(("", port))
        start = time.monotonic()
        end = start + 1.5
        replies = 0
        sent = 0
        # Three attempts for startup skew. Bound receive and reply work per run.
        for _ in range(128):
            now = time.monotonic()
            if now >= end:
                break
            if sent < attempts and now >= start + sent * 0.5:
                sock.sendto(query, ("255.255.255.255", port))
                sent += 1
            wake = end if sent == attempts else start + sent * 0.5
            sock.settimeout(wake - now)
            try:
                data, (host, remote_port) = sock.recvfrom(SIZE + 17)
            except TimeoutError:
                continue
            source = ipaddress.IPv4Address(host)
            if (
                remote_port != port
                or source not in addr.network
                or source
                in (
                    addr.ip,
                    addr.network.network_address,
                    addr.network.broadcast_address,
                )
                or source.is_multicast
                or source.is_unspecified
                or source.is_loopback
            ):
                continue
            role = data[8:9]
            if role not in ((b"D", b"B") if instance else (b"Q", b"R")):
                continue
            result = identity.verify(
                data, source, role, None if role in (b"Q", b"D") else nonce
            )
            if not result:
                continue
            peer, endpoint, token = result
            if role in (b"Q", b"D"):
                # Never install from a query. Only a reply proves freshness.
                if replies < 48:
                    sock.sendto(
                        identity.sign(
                            b"B" if instance else b"R",
                            addr.ip,
                            listen,
                            token,
                            instance or b"",
                        ),
                        (host, port),
                    )
                    replies += 1
            else:
                # Both sides need a hint. AXIS starts the handshake on demand.
                found[peer] = (
                    (endpoint, data[FRAME.size : -64]) if instance else endpoint
                )
    return found
