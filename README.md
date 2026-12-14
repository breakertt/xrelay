# xrelay
[简体中文](README.zh.md)

xrelay is a Linux UDP relay that **splits a single QUIC connection across
multiple relay hosts, one datagram at a time**. It can use several paths at
once, send a missing packet over another path, and replace a failing relay
while the connection stays open.

The QUIC client sends to one local UDP port. The QUIC server sees one stable
source address and port. Neither application needs multipath support.
The relays forward the original ciphertext **without adding a header**.

## One connection, three relays

Suppose A and B have similar delays. C takes longer, so xrelay keeps it
authenticated and ready. Both ends can use A and B for the same transfer.

| Event | What xrelay does |
| --- | --- |
| All paths work | Each endpoint picks the path with the earliest estimated arrival. A can be faster for requests and B for replies. |
| A still answers probes, but packet 3 has no receipt | The client can resend packet 3 through another relay without changing the active paths. If both copies arrive, the receiver delivers one. |
| A stops responding | B keeps carrying traffic. Once C qualifies and both ends agree on the new paths, B and C share the transfer. |

![Two active relays and one warm relay. C replaces A while the landing keeps its upstream socket.](figures/xrelay-wire.svg)

The **landing** runs `xrelay server` near the QUIC server. It maps all paths
of a session to one upstream UDP socket. That socket stays open across relay
changes. The packet numbers in the example illustrate send order only.

## How xrelay chooses paths

- **One group per relay host.** xrelay probes IPv4, IPv6, and different UDP source ports separately. It picks a primary path within each group.
- **Actual delivery in both directions.** The endpoints compare keyed fingerprints of encrypted datagrams. They can detect loss or delay even while probes succeed. They never need to read QUIC ACKs.
- **Path quality and packet size.** xrelay compares RTT, jitter, loss, and late arrivals. Only paths that fit the whole datagram can carry it. Small score changes do not trigger a switch.
- **Packet order.** Separate encrypted tables describe the send order. The receiver waits briefly for gaps to close before it delivers later packets.
- **Limited repair traffic.** An overdue receipt can trigger a copy through another group. A QUIC v1 Initial or the first packet after a pause can use a second group immediately. When the fastest path changes, xrelay can copy packets still in transit.

Each relay authenticates the client before it installs two forwarding entries
in XDP. XDP rewrites addresses and ports in both directions. Separate encrypted
control packets carry probes, schedules, and receipts. QUIC still provides
end-to-end encryption and payload authentication.

## Choose how many relays carry traffic

This [client configuration](docs/reference.md#build-and-run) excerpt permits
up to two active groups and keeps the third available:

```json
{
  "groups": [
    {"name": "A", "entries": ["a.example.net:5443"]},
    {"name": "B", "entries": ["b.example.net:5443"]},
    {"name": "C", "entries": ["c.example.net:5443"]}
  ],
  "max_active_groups": 2
}
```

| `max_active_groups` | Behavior |
| --- | --- |
| `1` | One group carries traffic. Other groups stay available for failover. Cross-group repair is off. |
| `2` or more | Up to this many groups share traffic. The actual count depends on path quality. |
| Omitted | All qualifying groups can share traffic, up to eight. |

Large delay differences can reorder packets and reduce QUIC throughput.
If you need failover alone, start with `1`.

## Quick start

Use one Linux host for each role. Only the relays need native XDP with
multi-buffer support, IP forwarding, and a quota command.

| Role | Example packet path |
| --- | --- |
| `client` | QUIC client → `127.0.0.1:7000` → selected relays |
| `relay` | UDP 5443 → XDP → `landing.example.net:443` |
| `server` | UDP 443 → one socket per session → QUIC server at `127.0.0.1:8443` |

Download `xrelay-release` from a successful [CI run](https://github.com/breakertt/xrelay/actions/workflows/ci.yml).
Extract the archive. On Debian or Ubuntu, install the matching amd64 or arm64 `.deb`:
The executable includes the XDP program. The package also includes a systemd template.
Installation starts no services.

```sh
sudo apt install ./xrelay_*_"$(dpkg --print-architecture)".deb
```

1. Generate [two keys](docs/reference.md#build-and-run). Share one between the client and landing. Share the other between the client and relays.
2. Configure the [client and landing](docs/reference.md#build-and-run) and [each relay](docs/reference.md#authenticated-xdp-entry). Replace the example addresses, interfaces, and quota.
3. Start the [services](docs/reference.md#service-setup-health-and-cleanup) in this order: landing, relays, client.
4. Point the QUIC client at `127.0.0.1:7000`. Keep the original TLS server name and certificate checks.

On the client, check the selected groups, payload limits, and repair counters:

```sh
sudo /opt/xrelay/xrelayctl health client
```

## Limits

- xrelay does not split datagrams. The default UDP payload limit is 1400 bytes. If no selected path fits a datagram, xrelay drops it.
- If an application needs identical UDP datagrams, set `deduplicate` to `false` at both ends. This also disables repair.
- A landing restart closes the upstream sockets. Existing connections can require a reconnect.

[Build from source](docs/reference.md#service-setup-health-and-cleanup) · [Selection rules](docs/reference.md#group-selection) · [Loss recovery](docs/reference.md#delayed-repair-copies) · [MTU](docs/reference.md#mtu) · [Tests](docs/reference.md#verification) · [GPL-2.0-only](LICENSE)
