# xrelay

[简体中文](README.zh.md) · [Releases](https://github.com/breakertt/xrelay/releases) · [Configuration reference](docs/reference.md)

xrelay is a Linux UDP relay that lets **one QUIC connection use multiple
paths at once**. It selects a path for each datagram. It can resend a missing
datagram through another relay or switch relays during a transfer.

The QUIC client sends to one local UDP port. The QUIC server sees one stable
source address and port. Neither application needs multipath support.
The relays forward the original ciphertext **without adding a header**.
Probes, order tables, and extra copies use additional bandwidth.

## One connection, three relays

Suppose the client selects two groups. A carries requests faster and B carries
replies faster. C stays ready for repairs and failover.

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
- **Independent paths in each direction.** Each sender compares delay, queue time, and delivery on paths that fit the datagram. A slow return path can still carry fast requests.
- **Short bursts.** A QUIC v1 Initial or a short burst on a high-delay path can use up to three groups immediately. The receiver keeps the first copy.
- **Bulk transfers.** The receiver estimates path rates from the time between large datagrams. It reports the first complete set of rates immediately. The sender uses these rates to estimate queue times and distribute traffic.
- **Packet order and repair.** A separate encrypted table describes the send order. The receiver waits briefly for gaps. Missing receipts can trigger repairs through another group.

Each relay authenticates the client before it installs two forwarding entries
in XDP. XDP rewrites addresses and ports in both directions. Separate encrypted
control packets carry probes, schedules, and receipts. QUIC still provides
end-to-end encryption and payload authentication.

## Choose how many relays carry traffic

This [client configuration](docs/reference.md#build-and-run) limits the
original datagrams to two groups. The third can still carry repair copies:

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

Paths that share a bottleneck do not add capacity. Large delay differences
can reorder packets and reduce QUIC throughput.
If you need failover alone, start with `1`.

## Quick start

Install xrelay on the client, each relay, and the landing.
Only the [relays](docs/reference.md#authenticated-xdp-entry) need native XDP
with multi-buffer support, IP forwarding, and a quota command.

| Role | Example packet path |
| --- | --- |
| `client` | QUIC client → `127.0.0.1:7000` → selected relays |
| `relay` | UDP 5443 → XDP → `landing.example.net:443` |
| `server` | UDP 443 → one socket per session → QUIC server at `127.0.0.1:8443` |

### Install

[v0.0.1](https://github.com/breakertt/xrelay/releases/tag/v0.0.1) includes
static Linux binaries and Debian packages for amd64 and arm64.
Each binary includes the XDP program. The package also includes `xrelayctl`,
the quota helper, and a systemd template. Installation starts no services.

On Debian or Ubuntu, run these commands in an empty directory on each host:

```sh
version=0.0.1
base="https://github.com/breakertt/xrelay/releases/download/v$version"
pkg="xrelay_${version}_$(dpkg --print-architecture).deb"
curl -fSLO "$base/$pkg" &&
curl -fSLO "$base/SHA256SUMS" &&
sha256sum --check --ignore-missing SHA256SUMS &&
sudo apt install "./$pkg"
```

### Configure and start

1. Generate [two keys](docs/reference.md#build-and-run). Share one between the client and landing. Share the other between the client and relays.
2. Configure the [client and landing](docs/reference.md#build-and-run) and [each relay](docs/reference.md#authenticated-xdp-entry). Replace the example addresses, interfaces, and quota.
3. Start the [services](docs/reference.md#service-setup-health-and-cleanup) in this order: landing, relays, client.
4. Point the QUIC client at `127.0.0.1:7000`. Keep the original TLS server name and certificate checks.

On the client, check `selected_groups`, `effective_mtu`, and `repairs`:

```sh
sudo /opt/xrelay/xrelayctl health client
```

## Limits

- xrelay does not split datagrams. The default UDP payload limit is 1400 bytes. If no selected path fits a datagram, xrelay drops it.
- Copies and a short wait for missing packets can reduce loss and reordering. They do not guarantee delivery or packet order.
- If an application needs identical UDP datagrams, set `deduplicate` to `false` at both ends. This also disables repair.
- A landing restart closes the upstream sockets. Existing connections can require a reconnect.

[Build from source](docs/reference.md#service-setup-health-and-cleanup) · [Selection rules](docs/reference.md#group-selection) · [Loss recovery](docs/reference.md#repair-copies) · [MTU](docs/reference.md#mtu) · [Tests](docs/reference.md#verification) · [GPL-2.0-only](LICENSE)
