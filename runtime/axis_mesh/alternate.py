"""Optional authenticated side channels. Only AXIS ciphertext enters a tunnel."""

import asyncio
import ipaddress
import json
import os
import secrets
import stat
import time

from cryptography.exceptions import InvalidSignature

from .wan import send


def turn_settings(path):
    if not path:
        return {}
    with path.open() as f:
        info = os.fstat(f.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise ValueError("use a private, locally owned TURN file")
        try:
            cfg = json.load(f)
            host, port = cfg["host"], cfg["port"]
            if (
                not all(
                    isinstance(cfg[k], str) and cfg[k]
                    for k in ("host", "username", "password")
                )
                or not isinstance(port, int)
                or not 0 < port <= 65535
            ):
                raise ValueError
        except (TypeError, KeyError, ValueError):
            raise ValueError("invalid TURN settings") from None
        return {
            "turn_server": (host, port),
            "turn_username": cfg["username"],
            "turn_password": cfg["password"],
            "turn_transport": "tcp",
            "turn_ssl": True,
        }


def allowed(host, networks):
    addr = ipaddress.ip_address(host)
    return not (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
        or getattr(addr, "scope_id", None)
    ) and any(addr in net for net in networks)


def context(node, source, target, first, second):
    return b"axis-mesh-side-v1" + node.policy.digest + source + target + first + second


class Alternate:
    def __init__(self, node, args):
        self.node = node
        self.networks = args.ice_net
        self.turn = turn_settings(args.turn_file)
        self.sessions = {}
        self.ready = {}
        self.last = {}
        self.sent = {}
        self.jobs = set()
        self.relay = None
        self.share = args.share_relay
        self.via = None
        self.seq = 0
        self.replayed = {}
        self.refresh_after = {}
        self.available = set()
        self.demand = set()
        self.accept_after = {}
        if args.via:
            self.via = next(
                (l for l in node.links.values() if l.address == args.via), None
            )
            if not self.via:
                raise ValueError("choose a signed peer tunnel address for --via")
        if self.turn and not self.networks:
            raise ValueError("allow the TURN relay address range using --ice-net")
        if self.networks:
            try:
                import aioice
            except ImportError:
                raise ValueError("install aioice 0.15.1 to use ICE") from None
            if aioice.__version__ != "0.15.1":
                raise ValueError("this preview uses aioice 0.15.1")
        if args.derp:
            from .derp import Relay

            self.relay = Relay(args.derp, self)

    def signal(self, link, body):
        if not self.node.writer or not link.instance or len(body) > 3700:
            return False
        self.seq += 1
        data = self.seq.to_bytes(8, "big") + body
        ctx = context(
            self.node, self.node.local, link.key, self.node.instance, link.instance
        )
        send(
            self.node.writer,
            b"X" + link.key + data + self.node.private.sign(ctx + data),
        )
        return True

    def reset(self, link):
        self.stop(link)
        self.last.pop(link, None)
        self.available.discard(link)
        self.accept_after.pop(link, None)
        self.refresh_after.pop(link, None)
        self.sent.pop(link, None)
        if self.relay:
            self.relay.keys.pop(link, None)
            self.relay.ready.pop(link, None)
            self.relay.pending.pop(link, None)
        self.replayed = {k: v for k, v in self.replayed.items() if link.key not in k}

    def stop(self, link):
        self.ready.pop(link, None)
        old = self.sessions.pop(link, None)
        if old:
            old[2].cancel()

    def receive(self, link, data):
        if not link.instance or not 74 <= len(data) <= 3772:
            return
        seq = int.from_bytes(data[:8], "big")
        if seq <= self.last.get(link, 0):
            return
        ctx = context(
            self.node, link.key, self.node.local, link.instance, self.node.instance
        )
        try:
            self.node.keys[link.key].verify(data[-64:], ctx + data[:-64])
        except InvalidSignature:
            return
        self.last[link] = seq
        msg = data[8:-64]
        if (
            msg == b"refresh"
            and self.networks
            and time.monotonic() >= self.refresh_after.get(link, 0)
        ):
            self.refresh_after[link] = time.monotonic() + 5
            self.stop(link)
            self.accept_after.pop(link, None)
            self.sent.pop(link, None)
        elif msg == b"available" and self.networks and link not in self.available:
            self.available.add(link)
            self.sent.pop(link, None)
        elif self.relay and msg[:1] == b"D" and len(msg) == 33:
            if self.relay.keys.get(link) != msg[1:]:
                self.relay.ready.pop(link, None)
                self.relay.pending.pop(link, None)
                self.relay.keys[link] = msg[1:]
        elif self.networks and len(msg) > 17 and msg[:1] in (b"O", b"A"):
            sid = msg[1:17]
            if msg[:1] == b"O" and link.key < self.node.local:
                if link.active or link.tcp or link in self.sessions:
                    return
                if time.monotonic() >= self.accept_after.get(link, 0):
                    self.accept_after[link] = time.monotonic() + 5
                    self.start(link, sid, msg[17:])
            elif msg[:1] == b"A" and self.node.local < link.key:
                job = self.sessions.get(link)
                if job and job[0] == sid and not job[1].done():
                    job[1].set_result(msg[17:])

    def start(self, link, sid, remote=None):
        answer = asyncio.get_running_loop().create_future()
        task = asyncio.create_task(self.negotiate(link, sid, remote, answer))
        self.jobs.add(task)
        task.add_done_callback(self.jobs.discard)
        self.sessions[link] = (sid, answer, task)
        self.sent[link] = time.monotonic()

    def refresh(self):
        now = time.monotonic()
        for link in self.node.links.values():
            if not link.instance:
                continue
            if link.active or link.tcp:
                self.demand.discard(link)
                self.sent.pop(link, None)
                if link in self.sessions:
                    self.stop(link)
                continue
            if not self.node.writer or now - self.sent.get(link, -100) < 30:
                continue
            self.sent[link] = now
            if self.relay:
                self.signal(link, b"D" + self.relay.public)
            if self.networks and link not in self.sessions:
                self.signal(link, b"available")
                if (
                    self.node.local < link.key
                    and link in self.available
                    and link in self.demand
                ):
                    self.start(link, secrets.token_bytes(16))

    async def negotiate(self, link, sid, remote, answer):
        import aioice

        networks = self.networks
        overlay = {
            prefixes[0].split("/")[0] for _, prefixes in self.node.policy.members
        }

        class Scoped(aioice.Connection):
            async def get_component_candidates(self, component, addresses, timeout=5):
                addresses = [
                    a
                    for a in addresses
                    if a in local and a not in overlay and allowed(a, networks)
                ][:8]
                return await super().get_component_candidates(
                    component, addresses, timeout
                )

        conn = Scoped(
            ice_controlling=remote is None,
            stun_server=next(iter(self.node.observations.servers), None),
            **self.turn,
        )
        try:
            local, _ = await asyncio.to_thread(self.interfaces)
            await asyncio.wait_for(conn.gather_candidates(), 10)
            choices = [
                c.to_sdp() for c in conn.local_candidates if allowed(c.host, networks)
            ][:16]
            body = json.dumps(
                [conn.local_username, conn.local_password, choices]
            ).encode()
            if not choices or not self.signal(
                link, (b"O" if remote is None else b"A") + sid + body
            ):
                return
            if remote is None:
                remote = await asyncio.wait_for(answer, 12)
            user, password, candidates = json.loads(remote)
            if (
                not isinstance(user, str)
                or not isinstance(password, str)
                or not isinstance(candidates, list)
                or len(candidates) > 16
            ):
                return
            conn.remote_username = user
            conn.remote_password = password
            for raw in candidates:
                c = aioice.Candidate.from_sdp(raw)
                if (
                    c.component == 1
                    and c.transport.lower() == "udp"
                    and 1024 <= c.port <= 65535
                    and c.host not in overlay
                    and allowed(c.host, networks)
                ):
                    await conn.add_remote_candidate(c)
            await conn.add_remote_candidate(None)
            await asyncio.wait_for(conn.connect(), 15)
            pair = next(p for p in conn.get_statistics() if p.selected)
            label = f"{pair.local_candidate.type} to {pair.remote_candidate.type}"
            dev = local.get(pair.local_candidate.host)
            if dev:
                label += f" via {dev}"
            queue = asyncio.Queue(64)
            self.ready[link] = queue
            print(link.address, "ICE selected", label, flush=True)

            async def incoming():
                seen = False
                while True:
                    data = await conn.recv()
                    if 0 < len(data) <= 2048:
                        link.tunnel.sendto(data)
                        if not seen:
                            print(
                                link.address,
                                "ICE received ciphertext",
                                label,
                                flush=True,
                            )
                            seen = True

            async def outgoing():
                while True:
                    await conn.send(await queue.get())

            pumps = [asyncio.create_task(f()) for f in (incoming, outgoing)]
            try:
                await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for pump in pumps:
                    pump.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
        except Exception as exc:  # noqa: BLE001 - isolate optional provider errors
            print(link.address, "ICE unavailable", type(exc).__name__, flush=True)
        finally:
            if self.sessions.get(link, (None,))[0] == sid:
                self.sessions.pop(link, None)
                self.ready.pop(link, None)
            try:
                await conn.close()
                print(link.address, "ICE released", flush=True)
            except (OSError, ConnectionError, asyncio.TimeoutError):  # noqa: UP041
                print(link.address, "ICE release unconfirmed", flush=True)

    def transmit(self, link, data):
        if link not in self.demand:
            self.demand.add(link)
            self.sent.pop(link, None)
        queue = self.ready.get(link)
        if queue and not queue.full():
            queue.put_nowait(data)
            return True
        if self.relay and self.relay.transmit(link, data):
            return True
        if (
            not self.node.writer
            and self.via
            and link is not self.via
            and self.via.active
            and link.instance
        ):
            self.seq += 1
            payload = self.node.local + link.key + self.seq.to_bytes(8, "big") + data
            tag = (
                b"axis-hop-v1"
                + self.node.policy.digest
                + self.node.instance
                + self.via.key
                + self.via.instance
                + link.instance
            )
            path = self.via.active
            path.socket.sendto(
                b"AXMH" + payload + self.node.private.sign(tag + payload), path.endpoint
            )
            return True
        return False

    def hop(self, path, data):
        if not path.direct or not 136 < len(data) <= 2184:
            return
        source, target = data[:32], data[32:64]
        sender = path.primary
        if target == self.node.local and sender is self.via:
            origin = self.node.links.get(source)
            if not origin or origin is sender:
                return
            via, final = sender.key, self.node.instance
        elif self.share and sender.key == source and target != source:
            final_link = self.node.links.get(target)
            if not final_link or not final_link.active:
                return
            via, final = self.node.local, final_link.instance
        else:
            return
        seq = int.from_bytes(data[64:72], "big")
        channel = (source, target, via)
        if seq <= self.replayed.get(channel, 0):
            return
        middle = self.node.instance if via == self.node.local else sender.instance
        first = self.node.links[source].instance
        if not first or not final or not middle:
            return
        tag = b"axis-hop-v1" + self.node.policy.digest + first + via + middle + final
        try:
            self.node.keys[source].verify(data[-64:], tag + data[:-64])
        except InvalidSignature:
            return
        if channel not in self.replayed and via != self.node.local:
            print("member relay received", flush=True)
        self.replayed[channel] = seq
        if via == self.node.local:
            out = final_link.active
            out.socket.sendto(b"AXMH" + data, out.endpoint)
        else:
            origin.tunnel.sendto(data[72:-64])

    def interfaces(self):
        import subprocess

        rows = json.loads(
            subprocess.check_output(["ip", "-j", "addr", "show", "up"], timeout=3)
        )
        addr = {
            info["local"]: row["ifname"]
            for row in rows
            if row.get("ifname")
            and row["ifname"] != self.node.device.interface
            and "LOWER_UP" in row.get("flags", [])
            for info in row.get("addr_info", [])
            if info.get("scope") == "global" and info.get("local")
        }
        routes = json.loads(
            subprocess.check_output(["ip", "-j", "route", "show", "default"], timeout=3)
        )
        return addr, sorted(
            (r.get("dev", ""), r.get("gateway", ""), r.get("metric", 0)) for r in routes
        )

    async def watch(self):
        import subprocess

        before = None
        while True:
            try:
                state = await asyncio.to_thread(self.interfaces)
            except (OSError, ValueError, subprocess.SubprocessError):
                await asyncio.sleep(3)
                continue
            if before is not None and state != before:
                print("Network changed, refreshing ICE paths", flush=True)
                for link in self.node.links.values():
                    self.stop(link)
                    self.accept_after.pop(link, None)
                    self.sent.pop(link, None)
                    if self.node.local > link.key:
                        self.signal(link, b"refresh")
                writer = self.node.writer
                if writer and writer.get_extra_info("sockname")[0] not in state[0]:
                    writer.close()
            before = state
            await asyncio.sleep(1)
