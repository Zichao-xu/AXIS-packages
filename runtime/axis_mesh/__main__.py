"""Apply or restore one local signed membership snapshot."""

import argparse
import fcntl
import os
import re
import sqlite3
import subprocess
from pathlib import Path

from .linux import Device
from .membership import Membership


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True)
    parser.add_argument("--mesh", required=True)
    parser.add_argument(
        "--admin", required=True, type=Path, help="pinned OpenSSH Ed25519 public key"
    )
    parser.add_argument(
        "--state", required=True, type=Path, help="private persistent SQLite database"
    )
    parser.add_argument(
        "--local", required=True, help="local AXIS public key in lowercase hex"
    )
    parser.add_argument(
        "--endpoint",
        action="append",
        default=[],
        metavar="KEY=IP:PORT",
        help="numeric bootstrap endpoint for a new member",
    )
    parser.add_argument(
        "policy",
        nargs="?",
        type=Path,
        help="signed JSON with adjacent .sig file. Omit to restore.",
    )
    parser.add_argument(
        "--lan", metavar="DEVICE", help="find and answer peers on this LAN"
    )
    parser.add_argument(
        "--lan-key", type=Path, help="local OpenSSH Ed25519 discovery key"
    )
    parser.add_argument("--lan-port", type=int, help="shared UDP discovery port")
    args = parser.parse_args()
    lan = args.lan
    if any(x is not None for x in (lan, args.lan_key, args.lan_port)):
        if (
            not lan
            or not args.lan_key
            or not args.lan_port
            or not 0 < args.lan_port <= 65535
        ):
            parser.error("supply a LAN device, key and UDP port together")
        try:
            from .lan import exchange
        except ImportError:
            parser.error("LAN discovery requires Python cryptography")
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,14}", args.interface):
        parser.error("invalid interface")
    os.umask(0o077)
    try:
        endpoints = dict(pair.split("=", 1) for pair in args.endpoint)
        store = Membership(args.state, args.mesh, args.admin.read_text())
        device = Device("/run/axis/" + args.interface + ".sock", args.interface)
        with Path(str(args.state) + ".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            device.status(args.local)
            if args.policy:
                body = args.policy.read_bytes()
                signature = Path(str(args.policy) + ".sig").read_bytes()
                policy = store.verify(body, signature)
                if len(policy.peers(args.local)) > 16:
                    raise ValueError("too many remote peers")
                store.accept(body, signature)

            exchanged = False

            def lookup(snapshot):
                nonlocal exchanged
                exchanged = True
                return exchange(
                    snapshot,
                    args.local,
                    args.lan_key,
                    lan,
                    args.lan_port,
                    device.listen_port,
                )

            state = device.sync(store, args.local, endpoints, lookup if lan else None)
            if lan and state and not exchanged:
                lookup(store.current())
            print(
                f"Applied version {store.current().version} on {args.interface} with {len(state)} peers"
            )
    except (
        ValueError,
        TypeError,
        OSError,
        EOFError,
        LookupError,
        RuntimeError,
        sqlite3.Error,
        subprocess.SubprocessError,
    ) as exc:
        parser.exit(1, f"Membership sync failed. {exc}\n")


if __name__ == "__main__":
    main()
