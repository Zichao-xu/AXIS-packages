"""Local Mesh policy. Only the application adapter changes live AXIS state."""

import hashlib
import ipaddress
import json
import re
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

NAMESPACE = "axis-mesh-membership-v1"


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate JSON field")
    return result


@dataclass(frozen=True)
class Snapshot:
    version: int
    members: tuple[tuple[str, tuple[str, ...]], ...]

    lan_keys: tuple[tuple[str, str], ...] = ()
    digest: bytes = b""
    hub: str = ""

    def peers(self, local):
        """A removed local member must withdraw every peer."""
        assigned = dict(self.members)
        if local not in assigned:
            return {}
        del assigned[local]
        return assigned


def _parse(body, mesh):
    policy = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(policy, dict) or policy.keys() - {"lan_keys", "hub"} != {
        "mesh",
        "version",
        "members",
    }:
        raise ValueError("expected a complete membership snapshot")
    if policy["mesh"] != mesh:
        raise ValueError("wrong mesh")
    version = policy["version"]
    if type(version) is not int or not 0 < version < 2**63:
        raise ValueError("invalid version")
    members = policy["members"]
    if not isinstance(members, dict):
        raise TypeError("expected public key to prefix list mapping")
    routes = []
    result = []
    for key, prefixes in sorted(members.items()):
        if (
            not re.fullmatch("[0-9a-f]{64}", key)
            or not 1 < int.from_bytes(bytes.fromhex(key), "little") < 2**255 - 19
        ):
            raise ValueError("invalid AXIS public key encoding")
        if not isinstance(prefixes, list) or not prefixes:
            raise ValueError("member has no assigned prefixes")
        for prefix in prefixes:
            if not isinstance(prefix, str) or "%" in prefix:
                raise ValueError("invalid prefix")
            net = ipaddress.ip_network(prefix, strict=True)
            if prefix != str(net) or not net.prefixlen:
                raise ValueError("expected canonical, non-default CIDR")
            routes.append(net)
        if len(prefixes) > 16 or len(",".join(prefixes)) >= 512:
            raise ValueError("prefix set exceeds AXIS service capacity")
        result.append((key, tuple(sorted(prefixes))))
    for family in (4, 6):
        prev = None
        for net in sorted(n for n in routes if n.version == family):
            if prev and prev.overlaps(net):
                raise ValueError("overlapping address assignments")
            prev = net
    keys = policy.get("lan_keys", {})
    if not isinstance(keys, dict) or not keys.keys() <= members.keys():
        raise ValueError("unknown LAN identity")
    for key in keys.values():
        if (
            not isinstance(key, str)
            or not re.fullmatch("[0-9a-f]{64}", key)
            or int(key, 16) == 0
        ):
            raise ValueError("invalid LAN signing key")
    if len(set(keys.values())) != len(keys):
        raise ValueError("duplicate LAN signing key")
    if "hub" in policy:
        from .wan import server_ip

        if not isinstance(policy["hub"], str) or set(keys) != set(members):
            raise ValueError(
                "WAN requires one signing key per member and a hub certificate"
            )
        server_ip(policy["hub"])
    return Snapshot(
        version,
        tuple(result),
        tuple(sorted(keys.items())),
        hashlib.sha256(body).digest(),
        policy.get("hub", ""),
    )


class Membership:
    """Store signed desired state separately from the current live peer set."""

    def __init__(self, database, mesh, admin_public):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", mesh):
            raise ValueError("invalid mesh name")
        parts = admin_public.strip().split()
        if (
            len(parts) < 2
            or parts[0] != "ssh-ed25519"
            or not re.fullmatch(r"[A-Za-z0-9+/]+=*", parts[1])
            or len(admin_public.strip().splitlines()) != 1
        ):
            raise ValueError("expected one pinned Ed25519 administrator key")
        self.database = database
        self.mesh = mesh
        self.signer = "admin ssh-ed25519 " + parts[1] + "\n"

    def verify(self, body, signature):
        with tempfile.TemporaryDirectory() as folder:
            signers = Path(folder) / "allowed"
            sig = Path(folder) / "signature"
            signers.write_text(self.signer)
            sig.write_bytes(signature)
            verified = subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    signers,
                    "-I",
                    "admin",
                    "-n",
                    NAMESPACE,
                    "-s",
                    sig,
                ],
                input=body,
                capture_output=True,
                check=False,
                timeout=5,
            )
            if verified.returncode:
                raise ValueError("invalid membership signature")
        return _parse(body, self.mesh)

    def accept(self, body, signature):
        candidate = self.verify(body, signature)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS policy (mesh TEXT PRIMARY KEY, body BLOB NOT NULL, signature BLOB NOT NULL)"
            )
            row = db.execute(
                "SELECT body, signature FROM policy WHERE mesh=?", (self.mesh,)
            ).fetchone()
            if row:
                current = self.verify(*row)
                if candidate.version < current.version:
                    raise ValueError("stale membership")
                if candidate.version == current.version:
                    if row[0] != body:
                        raise ValueError("conflicting membership version")
                    return current
            db.execute(
                "INSERT OR REPLACE INTO policy VALUES (?, ?, ?)",
                (self.mesh, body, signature),
            )
        return candidate

    def current(self):
        with closing(sqlite3.connect(self.database)) as db:
            row = db.execute(
                "SELECT body, signature FROM policy WHERE mesh=?", (self.mesh,)
            ).fetchone()
            if not row:
                raise LookupError("no accepted membership")
            return self.verify(*row)


def reconcile(snapshot, local, live, withdraw, install, replace):
    """Release moving prefixes before admission. Retain sessions for disjoint edits."""
    target = snapshot.peers(local)
    if len(target) > 16:
        raise ValueError("AXIS supports at most 16 peers")
    desired = [
        (owner, ipaddress.ip_network(p))
        for owner, networks in target.items()
        for p in networks
    ]
    retired = set()
    for key, prefixes in sorted(live.items()):
        if target.get(key) == prefixes:
            continue
        if key not in target or any(
            owner != key and ipaddress.ip_network(p).overlaps(net)
            for owner, net in desired
            for p in prefixes
        ):
            withdraw(key)
            retired.add(key)
    for key, prefixes in target.items():
        if key in live and key not in retired and live[key] != prefixes:
            replace(key, prefixes)
    for key, prefixes in target.items():
        if key not in live or key in retired:
            install(key, prefixes)
    return target
