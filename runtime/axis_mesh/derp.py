"""Optional DERP v2 client for an operator-provided HTTPS relay."""

import asyncio
import json
import secrets
import ssl
import struct
import time
from urllib.parse import urlsplit

HEADER = struct.Struct("!BI")


def write(writer, kind, payload):
    if writer.is_closing() or writer.transport.get_write_buffer_size() > 262144:
        return False
    writer.write(HEADER.pack(kind, len(payload)) + payload)
    return True


async def read(reader):
    kind, size = HEADER.unpack(await reader.readexactly(5))
    if size > 65536 + 32:
        raise ValueError("oversized DERP frame")
    return kind, await reader.readexactly(size)


class Relay:
    def __init__(self, url, owner):
        try:
            from nacl.public import PrivateKey
        except ImportError:
            raise ValueError("install PyNaCl to enable DERP") from None
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.path not in ("", "/", "/derp")
            or parsed.query
            or parsed.fragment
            or any(not 33 <= ord(c) < 127 for c in url)
        ):
            raise ValueError("use an HTTPS DERP server URL")
        self.host, self.authority, self.port = (
            parsed.hostname,
            parsed.netloc,
            parsed.port or 443,
        )
        self.private = PrivateKey.generate()
        self.public = bytes(self.private.public_key)
        self.owner = owner
        self.keys = {}
        self.ready = {}
        self.pending = {}
        self.writer = None

    async def handshake(self, reader, writer):
        from nacl.public import Box, PublicKey

        writer.write(
            f"GET /derp HTTP/1.1\r\nHost: {self.authority}\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n".encode()
        )
        headers = await reader.readuntil(b"\r\n\r\n")
        if headers.split(b"\r\n", 1)[0].split()[:2] != [b"HTTP/1.1", b"101"]:
            raise ValueError("DERP upgrade failed")
        kind, hello = await read(reader)
        if kind != 1 or len(hello) < 40 or hello[:8] != "DERP🔑".encode():
            raise ValueError("invalid DERP hello")
        box = Box(self.private, PublicKey(hello[8:40]))
        write(writer, 2, self.public + box.encrypt(b'{"version":2}'))
        kind, reply = await read(reader)
        if kind != 3 or json.loads(box.decrypt(reply)).get("version", 0) < 2:
            raise ValueError("DERP v2 required")

    def transmit(self, link, data):
        if (
            self.writer
            and link in self.keys
            and self.ready.get(link, 0) > time.monotonic()
        ):
            return write(self.writer, 4, self.keys[link] + b"F" + data)
        return False

    def packet(self, payload):
        link = next((l for l, key in self.keys.items() if key == payload[:32]), None)
        if not link:
            return
        kind, data = payload[32:33], payload[33:]
        if kind == b"F" and 0 < len(data) <= 2048:
            link.tunnel.sendto(data)
        elif kind == b"P" and len(data) == 16:
            write(self.writer, 4, payload[:32] + b"R" + data)
        elif kind == b"R" and len(data) == 16 and self.pending.get(link) == data:
            del self.pending[link]
            if self.ready.get(link, 0) < time.monotonic():
                print(link.address, "DERP path verified", flush=True)
            self.ready[link] = time.monotonic() + 10

    async def pump(self, reader):
        while True:
            kind, data = await asyncio.wait_for(read(reader), 90)
            if kind == 5:
                self.packet(data)
            elif kind == 18 and len(data) == 8:
                write(self.writer, 19, data)
            elif kind == 21:
                return

    def needed(self):
        return [
            l
            for l in self.keys
            if l in self.owner.demand
            and not l.active
            and not l.tcp
            and l not in self.owner.ready
        ]

    async def run(self):
        while True:
            if not self.needed():
                await asyncio.sleep(1)
                continue
            writer = task = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        self.host, self.port, ssl=ssl.create_default_context()
                    ),
                    10,
                )
                await asyncio.wait_for(self.handshake(reader, writer), 10)
                self.writer = writer
                task = asyncio.create_task(self.pump(reader))
                while self.needed() and not task.done():
                    for link in self.needed():
                        nonce = secrets.token_bytes(16)
                        self.pending[link] = nonce
                        write(writer, 4, self.keys[link] + b"P" + nonce)
                    await asyncio.wait([task], timeout=3)
                if task.done():
                    task.result()
            except Exception as exc:  # noqa: BLE001 - isolate optional provider errors
                print("DERP unavailable", type(exc).__name__, flush=True)
            finally:
                self.writer = None
                self.pending.clear()
                self.ready.clear()
                if writer:
                    writer.close()
                if task:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            await asyncio.sleep(3)
