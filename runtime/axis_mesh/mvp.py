"""Run a small signed AXIS network on a LAN or across IP networks."""

import argparse
import asyncio
import fcntl
import ipaddress
import json
import os
import secrets
import signal
import sqlite3
import subprocess as sp
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from .lan import exchange
from .linux import Device
from .membership import NAMESPACE, Membership, _parse
from .providers import observer
from .wan import Hub, Node, make_cert, server_ips

TUN = Path(__file__).resolve().parents[1] / "axis-tun"


def run(*args):
    return sp.check_output(args, text=True, timeout=10).strip()


def new_key(key):
    if not key.exists():
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)


def host(value):
    address = ipaddress.IPv4Address(value)
    if not any(
        address in ipaddress.ip_network(block)
        for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("choose a private IPv4 address for the tunnel")
    return str(address)


def init(root, address):
    address = host(address)
    key = root / "axis.key"
    public = run(TUN, "pubkey" if key.exists() else "genkey", key)
    new_key(root / "lan")
    lan = serialization.load_ssh_public_key((root / "lan.pub").read_bytes())
    raw = lan.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    print(json.dumps({"key": public, "lan": raw.hex(), "address": address}))


def sign(root, args):
    members, keys = {}, {}
    for file in args.cards:
        card = json.loads(file.read_bytes())
        key = card["key"]
        if key in members:
            raise ValueError("duplicate node")
        members[key] = [host(card["address"]) + "/32"]
        keys[key] = card["lan"]
    record = {
        "mesh": "mesh",
        "version": args.version,
        "members": members,
        "lan_keys": keys,
    }
    if args.hub:
        record["hub"] = args.hub.read_text()
    body = json.dumps(
        record,
        sort_keys=True,
    ).encode()
    _parse(body, "mesh")
    if not 2 <= len(members) <= 17:
        raise ValueError("provide 2 to 17 node cards")
    admin = root / "admin"
    new_key(admin)
    signature = sp.check_output(
        ["ssh-keygen", "-Y", "sign", "-q", "-n", NAMESPACE, "-f", admin], input=body
    )
    args.output.mkdir(mode=0o700)
    (args.output / "admin.pub").write_bytes((root / "admin.pub").read_bytes())
    (args.output / "members.json").write_bytes(body)
    (args.output / "members.json.sig").write_bytes(signature)
    print(
        f"Signed {len(members)} nodes. Transfer {args.output} over a trusted channel."
    )


def policy(root, bundle):
    pin = root / "trusted.pub"
    if not pin.exists() and not bundle:
        raise ValueError("first start requires a trusted network directory")
    public = pin.read_text() if pin.exists() else (bundle / "admin.pub").read_text()
    store = Membership(root / "network.db", "mesh", public)
    if bundle:
        if (bundle / "admin.pub").read_text() != public:
            raise ValueError("administrator changed")
        store.accept(
            (bundle / "members.json").read_bytes(),
            (bundle / "members.json.sig").read_bytes(),
        )
        if not pin.exists():
            with pin.open("x") as f:
                f.write(public)
    return store


@contextmanager
def tunnel(root, address, local):
    sockets = Path("/run/axis")
    existing = set(sockets.glob("axis*.sock"))
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        cfg = Path(tmp) / "mesh.conf"
        cfg.write_text(f"""[Interface]
PrivateKey = {(root / "axis.key").read_text().strip()}
Address = {address}
ListenPort = 42100
Table = off
Workers = 0
""")
        with (root / "axis.log").open("w") as log:
            proc = sp.Popen([TUN, "-R", "-f", cfg], stderr=log)
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        break
                    for path in set(sockets.glob("axis*.sock")) - existing:
                        device = Device(path, path.stem)
                        try:
                            device.status(local)
                        except (OSError, ValueError):
                            continue
                        yield proc, device
                        return
                    time.sleep(0.05)
                raise RuntimeError(f"AXIS could not start. Check {root / 'axis.log'}")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(3)
                    except sp.TimeoutExpired:
                        proc.kill()
                        proc.wait()


async def serve(operation):
    # Cancel the owner first. Its children must finish releasing gateway
    # leases before asyncio.run starts cancelling any remaining tasks.
    loop = asyncio.get_running_loop()
    owner = asyncio.current_task()
    stopping = False

    def stop():
        nonlocal stopping
        if not stopping:
            stopping = True
            owner.cancel()

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop)
    try:
        await operation
    except asyncio.CancelledError:
        if not stopping:
            raise
        print("Stopped", flush=True)
    finally:
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.remove_signal_handler(sig)


def up(root, args):
    local = run(TUN, "pubkey", root / "axis.key")
    store = policy(root, args.network)
    snapshot = store.current()
    members = dict(snapshot.members)
    if local not in members:
        raise ValueError("this node is not in the signed network")
    if len(members) > 17 or set(dict(snapshot.lan_keys)) != set(members):
        raise ValueError("need one LAN key per node and at most 17 nodes")
    for prefixes in members.values():
        if len(prefixes) != 1 or not prefixes[0].endswith("/32"):
            raise ValueError("expected a single private IPv4 address per node")
        host(prefixes[0][:-3])
    if bool(snapshot.hub) != (args.cmd == "join"):
        raise ValueError("use join for a WAN bundle or up for a LAN bundle")
    if snapshot.hub and server_ips(snapshot.hub).get(4, "") + "/32" in [
        p[0] for p in members.values()
    ]:
        raise ValueError("hub address overlaps a tunnel address")
    address = members[local][0]
    instance = secrets.token_bytes(16)
    seen = {}
    last = None
    state = None
    with tunnel(root, address, local) as (proc, device):
        print(
            f"Started {device.interface} at {address}. Waiting for peers.", flush=True
        )
        if snapshot.hub:
            return asyncio.run(
                serve(
                    Node(
                        store,
                        snapshot,
                        local,
                        root,
                        device,
                        args.stun,
                        args.mapping,
                        args.tcp,
                        args.lease,
                        args.check_udp,
                        args,
                    ).run(proc)
                )
            )
        while proc.poll() is None:
            try:
                found = exchange(
                    snapshot,
                    local,
                    root / "lan",
                    args.device,
                    42420,
                    device.listen_port,
                    instance,
                )
            except (OSError, sp.SubprocessError) as exc:
                if last != str(exc):
                    print(f"Waiting for LAN. {exc}", flush=True)
                last = str(exc)
                time.sleep(2)
                continue
            changed = state is None
            for key, record in found.items():
                changed |= seen.get(key) != record
                if key in seen and seen[key] != record:
                    device.edit(key)
                seen[key] = record
            if changed:
                hints = {key: value[0] for key, value in found.items()}
                state = device.sync(
                    store, local, hints, lambda _: {}, allow_pending=True
                )
            summary = sorted(members[k][0][:-3] for k in found)
            if summary != last:
                print(
                    f"Discovered {len(summary)}/{len(members) - 1} peers",
                    " ".join(summary),
                    flush=True,
                )
                last = summary
        raise RuntimeError("AXIS exited unexpectedly")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", type=Path, default=Path("/var/lib/axis-mesh"))
    commands = parser.add_subparsers(dest="cmd", required=True)
    commands.add_parser("init", help="print a public node card").add_argument("address")
    signer = commands.add_parser("sign", help="sign node cards into a new directory")
    signer.add_argument("output", type=Path)
    signer.add_argument("cards", type=Path, nargs="+")
    signer.add_argument("--version", type=int, default=1)
    signer.add_argument(
        "--hub", type=Path, help="include the hub certificate for WAN mode"
    )
    commands.add_parser(
        "hub-init", help="create a server identity and print its certificate"
    ).add_argument("address")
    for cmd, help_text in (
        ("hub", "run the rendezvous and relay server"),
        ("join", "start the WAN tunnel"),
    ):
        sub = commands.add_parser(cmd, help=help_text)
        sub.add_argument("network", type=Path, nargs="?")
        sub.add_argument(
            "--check-udp",
            action="store_true",
            help="enable optional UDP direction and filtering checks on both hub and node",
        )
        if cmd == "hub":
            sub.add_argument(
                "--filter-ip",
                type=ipaddress.IPv4Address,
                help="second local IP for return checks, implies --check-udp",
            )
        if cmd == "join":
            sub.add_argument(
                "--relay-only",
                action="store_true",
                help="use only the outbound TLS connection to the signed hub",
            )
            sub.add_argument(
                "--idle-test",
                action="store_true",
                help="sample idle IPv4 mappings with a diagnostic hub",
            )
            sub.add_argument(
                "--ice-net",
                action="append",
                type=ipaddress.ip_network,
                default=[],
                help="allow ICE addresses in this underlay network, repeatable",
            )
            sub.add_argument(
                "--turn-file", type=Path, help="private TURN TLS settings for ICE"
            )
            sub.add_argument("--derp", help="operator-controlled HTTPS DERP URL")
            sub.add_argument(
                "--via", help="consenting member tunnel IP for offline relay"
            )
            sub.add_argument(
                "--share-relay",
                action="store_true",
                help="forward signed single-hop traffic between direct members",
            )
            sub.add_argument(
                "--stun",
                type=observer,
                action="append",
                default=[],
                metavar="IP:PORT",
                help="query up to four IPv4 observers, repeating this option",
            )
            sub.add_argument(
                "--tcp",
                action="store_true",
                help="also attempt authenticated TCP simultaneous open",
            )
            sub.add_argument(
                "--lease",
                type=int,
                default=120,
                help="requested mapping lifetime in seconds",
            )
            sub.add_argument(
                "--mapping",
                choices=["auto", "pcp", "pmp", "upnp"],
                help="request a temporary UDP mapping on your IPv4 gateway",
            )
    start = commands.add_parser("up", help="start or resume the signed network")
    start.add_argument("device")
    start.add_argument("network", type=Path, nargs="?")
    args = parser.parse_args()
    if args.cmd == "join" and not 10 <= args.lease <= 3600:
        parser.error("lease must be 10 to 3600 seconds")
    if (
        args.cmd == "join"
        and args.relay_only
        and any(
            (
                args.mapping,
                args.tcp,
                args.ice_net,
                args.derp,
                args.stun,
                args.via,
                args.share_relay,
                args.turn_file,
                args.idle_test,
                args.check_udp,
            )
        )
    ):
        parser.error("relay-only mode cannot enable direct or other relay paths")
    root = args.home

    def stop(*_):
        raise KeyboardInterrupt

    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077:
            raise ValueError("use a private home owned by the current user (mode 0700)")
        with (root / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.cmd == "init":
                init(root, args.address)
            elif args.cmd == "hub-init":
                make_cert(root, args.address)
            elif args.cmd == "hub":
                signal.signal(signal.SIGTERM, stop)
                snapshot = policy(root, args.network).current()
                if not snapshot.hub:
                    raise ValueError("sign the network with --hub")
                asyncio.run(
                    serve(
                        Hub(
                            snapshot,
                            args.check_udp,
                            str(args.filter_ip) if args.filter_ip else None,
                        ).run(root)
                    )
                )
            elif args.cmd == "sign":
                sign(root, args)
            else:
                signal.signal(signal.SIGTERM, stop)
                up(root, args)
    except BlockingIOError:
        parser.exit(
            1, "This Mesh home is already in use. Stop the current process first.\n"
        )
    except KeyboardInterrupt:
        print("Stopped")
    except (
        ValueError,
        TypeError,
        LookupError,
        OSError,
        RuntimeError,
        sp.SubprocessError,
        sqlite3.Error,
    ) as exc:
        parser.exit(1, f"Mesh could not {args.cmd}. {exc}\n")
