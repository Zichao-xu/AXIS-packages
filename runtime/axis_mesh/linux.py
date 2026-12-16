"""Root-side AXIS adapter. One writer and one dedicated Table=off interface."""

import ipaddress
import json
import os
import re
import socket
import subprocess

from .membership import reconcile


class Device:
    def __init__(self, path, interface, namespace=None):
        self.path = path
        self.interface = interface
        self.ip = ["ip"] if namespace is None else ["ip", "-n", namespace]

    def _call(self, body):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(5)
            sock.connect(str(self.path))
            sock.sendall(body.encode("ascii") + b"\n\n")
            buf = b""
            while not buf.endswith(b"\n\n"):
                chunk = sock.recv(8192)
                if not chunk:
                    raise EOFError("incomplete AXIS response")
                buf += chunk
        pairs = [line.split("=", 1) for line in buf.decode().splitlines() if line]
        field, value = pairs.pop()
        if field != "errno":
            raise ValueError("invalid AXIS response")
        if int(value):
            raise OSError(int(value), os.strerror(int(value)))
        return pairs

    def status(self, local=None):
        result = {}
        pairs = self._call("get=1")
        self.listen_port = int(dict(pairs).get("listen_port", 0))
        if local is not None and dict(pairs).get("local_public_key") != local:
            raise ValueError("wrong local identity or unmanaged device")
        for name, value in pairs:
            if name == "public_key":
                entry = result[value] = {"prefixes": []}
            elif name == "allowed_ip":
                entry["prefixes"].append(value)
            elif name.startswith("last_handshake"):
                entry[name] = int(value)
        return result

    def edit(self, key, prefixes=(), endpoint="-"):
        if not re.fullmatch("[0-9a-f]{64}", key) or not re.fullmatch(
            r"[0-9a-fA-F.\[\]:]+|-", endpoint
        ):
            raise ValueError("invalid identity or endpoint")
        text = ",".join(str(ipaddress.ip_network(p)) for p in prefixes) or "-"
        if (
            not re.fullmatch("[0-9a-f:.,/]+|-", text)
            or len(text) >= 512
            or len(prefixes) > 16
        ):
            raise ValueError("invalid AXIS prefix set")
        self._call(f"peer=1\n{key} {endpoint} {text}")

    def routes(self):
        owned = set()
        for family in ("-4", "-6"):
            data = subprocess.check_output(
                [
                    *self.ip,
                    family,
                    "-j",
                    "route",
                    "show",
                    "dev",
                    self.interface,
                    "proto",
                    "static",
                ],
                timeout=5,
            )
            for row in json.loads(data):
                owned.add(str(ipaddress.ip_network(row["dst"])))
        return owned

    def _route(self, op, prefix):
        subprocess.run(
            [*self.ip, "route", op, prefix, "dev", self.interface, "proto", "static"],
            check=True,
            timeout=5,
        )

    def sync(self, store, local, endpoints, discover=None, *, allow_pending=False):
        """Use only persisted verified policy. On failure re-read device and routes."""
        snapshot = store.current()
        old = {k: tuple(sorted(v["prefixes"])) for k, v in self.status(local).items()}
        missing = set()
        candidates = None

        def install(key, prefixes):
            nonlocal candidates
            if discover is not None and key not in endpoints:
                if candidates is None:
                    candidates = discover(snapshot)
                if key not in candidates:
                    missing.add(key)
                    return
                self.edit(key, prefixes, candidates[key])
            else:
                self.edit(key, prefixes, endpoints.get(key, "-"))

        target = reconcile(
            snapshot,
            local,
            old,
            self.edit,
            install,
            self.edit,
        )
        for key in missing:
            del target[key]
        desired = {prefix for prefixes in target.values() for prefix in prefixes}
        owned = self.routes()
        for prefix in sorted(owned - desired):
            self._route("del", prefix)
        for prefix in sorted(desired - owned):
            self._route("add", prefix)
        state = self.status(local)
        if {
            k: tuple(sorted(v["prefixes"])) for k, v in state.items()
        } != target or self.routes() != desired:
            raise RuntimeError("membership did not converge")
        if missing and not allow_pending:
            raise RuntimeError(
                f"No signed LAN response for {len(missing)} new peer(s). Retry discovery."
            )
        return state
