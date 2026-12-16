# AXIS Mesh Linux preview

Use 2 to 17 Linux nodes. Choose LAN mode for a trusted broadcast network or WAN mode for different IP networks. You need
root, TUN, Python 3.10 or newer with cryptography, iproute2 and OpenSSH
client tools. For example, on Debian or Ubuntu install missing packages
with `sudo apt install python3 python3-cryptography iproute2 openssh-client`.
For LAN mode allow UDP 42420 for discovery and 42100 for AXIS on this LAN only.
Use a single IPv4 address per LAN interface. Install the preview
from the signed repository or verify the standalone archive.

## 1. Create one public card on each machine

Choose a free private address per node outside all existing networks.
Run the first command on A and the second on B. Keep the private state
in /var/lib/axis-mesh on its own machine. Repeating init reuses the keys.

```sh
sudo axis init 10.77.0.1 > a.json
sudo axis init 10.77.0.2 > b.json
```

## 2. Choose LAN or WAN

For WAN, update the hub and all nodes to this build to use peer-reflexive port
discovery. If a signed retry arrives from a different port on the
advertised IP, the receiving node challenges that port before using it.
By default, failed UDP checks leave traffic on the relay.
No new keys or extra firewall openings are needed for this feature.

### WAN with your own public Linux server

Use a separate unprivileged account on a reachable host with the public
IPv4 or IPv6 address assigned directly to a local interface. The hub needs Python and
cryptography, OpenSSH client tools and inbound TCP and UDP 42421.
The server needs no TUN or node private keys. Use one private home
per network. Replace the example address and LAN interface throughout.

Run once on the hub, then transfer only the public certificate to the
administrator over a trusted channel. The public file can also be copied
from the hub home. Do not distribute hub.key.

```sh
axis --home ~/.axis-hub hub-init 192.0.2.1 > hub.pem
```

For a dual-stack hub use `hub-init 192.0.2.1,2001:db8::1` instead.
For IPv6 alone use `hub-init 2001:db8::1`. Nodes race the signed
addresses. The inner tunnel still uses private IPv4.

On the administrator machine verify both public cards and the server
certificate, then sign the complete set. The certificate is valid for
one year. Plan to sign a newer bundle with a new hub identity before expiry.

```sh
sudo axis sign network a.json b.json --hub hub.pem
```

Transfer only the resulting network directory via trusted channels to
the hub and each node. The initial import pins the included administrator
key. Make the directory readable by the hub account.

Start the hub and leave it running.

```sh
axis --home ~/.axis-hub hub network
```

On each node, allow outbound TCP and UDP to the hub, plus outbound UDP
to peers for direct traffic. No inbound port forwarding is required on
the nodes. Start each node, then ping the other tunnel address.

```sh
sudo axis join network
```

Later use `axis --home ~/.axis-hub hub` on the server and
`sudo axis join` on nodes. Keep the processes running and stop with
Ctrl+C. A hub connection alone does not prove peer connectivity.
Look for the peer's tunnel address and try real traffic. When UDP
fails, data uses the TLS relay. A direct connection can survive loss
of the hub. A relay-only connection needs the hub. The hub sees member
identities, public endpoints, timing and volume. It forwards encrypted
AXIS packets. This preview has no traffic quotas or high availability.
Use a small trusted group. Monitor the server and its bandwidth.

### Optional WAN paths

Add options to each applicable join command, including on restart.

- Use `--tcp` on both peers to try direct TCP when UDP fails. Allow
  outbound peer TCP. A failed attempt leaves the relay available.
- Repeat `--stun 192.0.2.40:3478` with up to four trusted IPv4 observers.
  Replace the example. Each observer sees the node's external endpoint.
  Compare two ports on one host and one port across hosts to measure
  mapping changes. Missing comparisons are reported as unknown.
- Use `--mapping auto` only with permission to open a UDP port on
  your own gateway. It tries PCP, NAT-PMP and then UPnP. Select
  `pcp`, `pmp` or `upnp` to limit it to one method. UPnP requires
  the optional Python miniupnpc module. Use one private IPv4 gateway
  and a hub with IPv4. The default request is 120 seconds. Set
  `--lease` between 10 and 3600 seconds. Gateways may change the
  duration. Normal shutdown attempts release. Check the gateway
  after an abrupt exit.

A gateway lease or STUN reply alone cannot promote a path. The hub
checks reachability and the peers independently verify signed probes.
If the gateway and hub see different IPv4 addresses, Mesh skips the
inner address and can still try a matching STUN observation. Different
addresses may indicate another NAT or different uplinks. A missed
external lease check withdraws the mapped candidate and can trigger
one early refresh per renewal interval. Other paths remain eligible.
Update both clients and the hub to enable mapping recovery.

### Optional UDP diagnostics

Run the hub and the node with `--check-udp`. Both must opt in.
The node reports changes in UDP registration to the hub by address
family. When the hub sees no outbound packet, return reachability
is unknown. A missing reply can also mean loss or delay.

The IPv4 hub can send a return check from a different port. To compare
a different source IP on UDP 42421, also pass `--filter-ip 192.0.2.2`
to the hub. Replace the example with a second local IPv4 address you
control. The hub checks only the confirmed node endpoint, at most once
per 30 seconds per control connection. Results do not change routing
or establish direct peer connectivity. IPv6 reports direction only.

### LAN without a server

Collect only the public JSON files. Verify the owners and addresses.
On the administrator machine, from a directory containing both cards, run

```sh
sudo axis sign network a.json b.json
```

The administrator can also be A. Transfer the **network directory only**
to each node via an authenticated channel. The first import trusts the
included administrator key. Never copy the private state directory.

### Connect each LAN machine

Use `ip -br -4 addr` to identify the LAN device. Replace eth0 as needed.
Run in the foreground on each machine, in any order.

```sh
sudo axis up eth0 network
```

When the peer appears, try `ping 10.77.0.2` from A, then use normal apps
with the tunnel addresses. Discovery shows signed replies in the last
window. AXIS authenticates on first traffic. Stop with Ctrl+C.
For later starts on the same machine use `sudo axis up eth0`.

## Changes and limits

To add or remove nodes, sign the complete new set with the same admin
and an increasing version, for example
`sudo axis sign --version 2 network-v2 a.json b.json c.json`.
For WAN include the same --hub hub.pem option and update the hub too.
Stop the old processes and import the new directory on every remaining
node. Offline nodes retain their prior trust until updated. Protect the
state directory from deletion and rollback. This preview has no remote
revocation or automatic policy distribution.

The preview uses the Linux userspace tunnel. LAN mode needs working LAN
broadcast, matching signed membership and a running process per machine.
Neither mode installs a background service.
Restarting a peer process can require application reconnection. WAN
endpoint changes use a new signed path check within the session. Discovery
broadcasts reveal the discovery key, policy digest and port to the LAN.
The low-level one-shot CLI uses a separate discovery mode.

### Optional WAN fallback paths

Upgrade the hub and peers together. All options below are off by default.
Install optional packages in the Python environment that runs Mesh.
Keep the control hub trusted. It carries signed candidate information,
including ICE credentials, and sees connection metadata.

- Use `--ice-net 192.0.2.0/24` on both ends with aioice 0.15.1.
  Replace the example with authorized underlay ranges. Repeat for
  separate uplinks and permitted relay ranges. Use narrow prefixes.
  ICE exchanges candidate addresses with signed members. Linux address
  and default route changes trigger fresh checks. The hub is needed
  to renegotiate. Do not include tunnel addresses.
- Add `--turn-file /path/to/turn.json` for TURN over TLS. The JSON
  object needs a host string, numeric port, username and password.
  Only the executing account may read the file. Use your own server.
  A selected native path closes the ICE connection and releases its
  allocation. A remote allocation can persist until expiry after a crash.
- On both peers specify `--derp https://relay.example.org` for your
  own DERP v2 service using PyNaCl. The relay must accept ephemeral
  clients. Verify the signed peer keys before sending traffic.
- To use a third member when the hub goes offline, run that member with
  `--share-relay`. On both endpoints add `--via 10.77.0.3`, replacing
  the example with its signed tunnel address. Both direct UDP paths
  to the member must be established first. Sharing permits all enrolled
  members to consume relay bandwidth. Use only small trusted groups.
- For an outbound-only tunnel use `--relay-only` on both ends. This
  carries tunnel traffic over the established TLS connection to the hub.
  No service is published on the hub. The hub must remain reachable.
- Use `--idle-test` with a hub running `--check-udp` to sample separate
  IPv4 mappings at 5, 15, 30, 60 and 120 seconds. Only successful
  samples extend idle peer check intervals, up to five seconds.
  An unanswered check cannot by itself prove expiry. Shutdown reports
  path-check UDP payload cost, excluding TLS, IP headers and application
  traffic. Short samples are projected to an hour.
