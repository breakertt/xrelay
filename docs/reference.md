# xrelay reference

See the [project overview and quick start](../README.md). Run shell commands from the repository root unless a command changes directory.

xrelay forwards unchanged QUIC UDP payloads through several paths to one fixed endpoint.
Across relay changes, the landing keeps one upstream UDP socket per session.
Each deployed entry uses the authenticated XDP relay. Pure DNAT/SNAT is not a supported deployment.
IPv4 and IPv6 entries have separate measurements and source ports.

xrelay adds **zero bytes to application datagrams**. The protocol calls these datagrams business traffic.
QUIC supplies payload encryption. xrelay suppresses identical received datagrams before delivery to the application or upstream socket.
Generic UDP tests can set `deduplicate` to `false` at both ends.
xrelay uses encrypted control packets to authenticate source bindings, probe paths, and select return lanes.
It does not inspect website flows inside a QUIC connection or select Internet exits.

## Requirements

- Linux, Rust through rustup, and access to Cargo dependencies.
- The same 32-byte random key and UDP payload budget on the client and landing.
- A separate 32-byte random key on the client and all relays.
- A local QUIC application and an endpoint UDP service.
- A free UDP port for each listener. TCP services can use the same port number.
- [Native XDP and a quota command](#authenticated-xdp-entry) on each relay.

## Build and run

Follow the [service installation steps](#service-setup-health-and-cleanup) on each host.
On the client, generate both keys once in a new private directory:

```sh
umask 077
keys=$(mktemp -d)
head -c 32 /dev/urandom > "$keys/xrelay.key"
head -c 32 /dev/urandom > "$keys/relay.key"
sudo install -m 0600 "$keys/xrelay.key" "$keys/relay.key" /etc/xrelay/
```

Use a trusted channel to transfer `xrelay.key` to the landing and `relay.key` to each relay.
Install each key under `/etc/xrelay/` with mode `0600`. Keep the two keys separate.

On the landing, create `/etc/xrelay/server.json` with separate IPv4 and IPv6 wildcard listeners:

```json
{
  "key_file": "/etc/xrelay/xrelay.key",
  "listen": ["0.0.0.0:443", "[::]:443"],
  "upstream": "127.0.0.1:8443",
  "budget": 1400
}
```

On the client, create `/etc/xrelay/client.json`. Replace the example domains with relay names for the same landing:

```json
{
  "key_file": "/etc/xrelay/xrelay.key",
  "listen": "127.0.0.1:7000",
  "groups": [
    {"name": "A", "entries": ["a.example.net:5443"]},
    {"name": "B", "entries": ["b.example.net:5443"]},
    {"name": "C", "entries": ["c.example.net:5443"]}
  ],
  "max_active_groups": 2,
  "relay_key_file": "/etc/xrelay/relay.key",
  "max_lanes_per_entry": 2,
  "budget": 1400
}
```

Configure [each relay](#authenticated-xdp-entry) before you start the services.
Point the QUIC client at `127.0.0.1:7000`.
Keep the original server name for TLS certificate verification.
Server listeners accept wildcard or assigned local addresses. IPv6 sockets accept only IPv6, so the two wildcard listeners do not overlap.
Each binding includes the received local address and interface. Replies use that destination address as their source through UDP pktinfo.
Client entries accept hostnames or literal addresses. IPv6 link-local literals require a numeric scope, for example `[fe80::2%2]:443`.
A port below 1024 can require root or `CAP_NET_BIND_SERVICE`, depending on the host configuration.

## Group selection

Each group names one relay machine. IPv4, IPv6, and random source ports remain lanes within that group.
The client accepts one through eight groups and at most 24 configured entries.
Each group must have a distinct name with one through 64 bytes.
`max_active_groups` optionally limits the selected group count. Its default permits all configured groups.

xrelay uses adaptive round-robin across admitted groups.
For one active group with standby paths, set `max_active_groups` to `1`.
The client requires `relay_key_file` for every entry.

Each group has one primary lane and at most one temporary overlap lane.
Both directions rotate across groups. A temporary overlap copies only the datagram assigned to its own group.
The client keeps a healthy primary for at least ten seconds.
A challenger must improve its score by at least 15 percent for two seconds. Failure bypasses the hold time.

Scores use `RTT + 2 * deviation + 1000 * loss + late_ms + history_ms`, in milliseconds.
The loss term uses the larger of the probe loss estimate and the recent business loss estimate.
An additional group requires three successful probes and two seconds within all admission thresholds:

| Metric | Admission | Removal after two seconds |
| --- | --- | --- |
| Score | At most `best * 1.20 + 5 ms` | More than `best * 1.35 + 5 ms` |
| RTT difference from best | At most 20 ms | More than 30 ms |
| Loss estimate | At most 0.05 | More than 0.10 |

Three missed baseline health probes remove a lane immediately. A group without a usable lane leaves immediately.
When no group meets the admission thresholds, the best usable group provides the initial fallback.
If only one group carries traffic, a replacement normally needs a 15 percent advantage for two seconds.
The client normally keeps the current group for at least ten seconds. Business impairment removes this minimum.
Two consecutive baseline misses or at least 75 percent estimated business loss bypass both delays.
The hold never keeps a lane that fails the current size or eligibility checks.
Cold startup can select one group after its first 1232-byte round-trip probe. It does not wait for multi-group admission.
These thresholds express route quality. They do not estimate path capacity.

A generation identifies the complete schedule: groups, primary lanes, overlap lanes, and verified payload ceilings.
An exact retry repeats its acknowledgement. It does not restart timers or renew a replayed binding lease.
Different contents under the same generation fail. A stale acknowledgement cannot replace a newer pending schedule.
When the landing first applies the schedule, it starts its one-second overlap deadline.
The client starts its own deadline on the first matching acknowledgement.
Both endpoints expire overlaps without another control message. Binding and lane health expiry take precedence.

Control registration, selection, and retirement use a 1232-byte encrypted datagram, independent of the configured payload ceiling.
Only size probes can exceed that control budget.
The maximum schedule, with eight groups and two lanes per group, fits the control budget.
The control packet contains no second copy of the lane list.
When membership, overlap, or verified ceilings change, the client sends a schedule update.

Each lane has a connected UDP socket with an OS-assigned ephemeral source port.
A new lane must complete authentication and fresh qualification.
The client keeps one unclaimed warm application session, within a total limit of 16 sessions.
An application claims that session, and the client prepares a replacement.
The client waits for a matching selection acknowledgement before its first business transmission.
The client normally retries an unacknowledged selection after three seconds.

Active sessions expand one socket per second, up to 24 steady lanes.
`max_lanes_per_entry` is a ceiling. It does not reserve that many lanes for every entry.
The server permits 32 bindings per session. Eight slots remain available for replacement.
An active pool attempts an unselected-lane replacement every 30 seconds.
The client sends authenticated retirement for a removed lane. Its binding slot stays reserved until acknowledgement or the ordinary 60-second lease expires.
After 60 seconds without business traffic, the pool shrinks to one lane per retained resolved address.
Active primary probes use 0.7 to 1.3-second intervals. Candidates and idle sessions use 10 to 20-second intervals.
New lanes use the fast interval until they have three samples. Failure recovery and candidate promotion trigger fast probes.
The client removes application sessions after 120 seconds without business traffic.

xrelay discards duplicates by default. It compares full datagram contents, including after a hash collision.
Each application session and receive direction has a separate cache of at most 8192 entries.
Entries expire two seconds after first receipt. Repeats do not extend the deadline.
xrelay does not inspect encrypted inner flows. The `deduplicate: false` option preserves identical generic UDP datagrams.

### Business delivery feedback

If both endpoints discard duplicates, probes and Pongs can carry delivery reports inside the existing encrypted control packets.
Each report contains up to 16 recent fingerprints and their ages. Each lane uses its own authentication token as the SipHash key.
Business datagrams keep their original bytes and size. Older endpoints omit the reports and use probe measurements.

Each lane retains at most 512 outgoing fingerprints and 4096 incoming fingerprints.
Reports cover packets between 30 ms and three seconds old.
The receiver skips samples outside its history. A lost report contributes no measurements.
Reordering can cause a missing sample. The counts do not measure exact network loss.
The client health file shows `[samples, missing]` for `up` and `down` on each lane with samples.

Each direction needs at least two missing samples to raise the loss estimate.
The denominator is at least four. The worse direction determines the penalty.
`late_ms` measures excess delay relative to the control packet from the same direction.
The calculation compares local time intervals and requires no clock synchronization.
After ten seconds without an update, the immediate penalty expires.
Each update also sets `history_ms` to `0.75 * history_ms + 50 * loss` with the current business loss sample.
This lane history expires after 90 seconds without an update or on a new binding.

At 25 percent estimated business loss or 150 ms excess delay, the client accelerates standby probes for four seconds.
During recovery and QUIC startup, selection retries use four times the estimated RTT, between 0.5 and three seconds.
Switching groups does not send extra copies through the previous primary.
The server echoes the `rescue` field for older clients but ignores it for forwarding.

### Delayed repair copies

Both endpoints must support repair and discard duplicates. The client must permit at least two groups.
An authenticated probe authorizes a repair path and supplies its group, score and timeout. The Pong confirms support.
The original datagram still requires an acknowledged schedule. A repair can use a different authorized group without a schedule change.
Each path must have a valid binding and a verified payload ceiling large enough for the datagram.

Each receiver batches up to 16 keyed fingerprints for eight milliseconds, with a limit of 32 fingerprints per lane per second.
An encrypted receipt uses 68 bytes plus eight bytes per fingerprint. Each binding has an independent receipt sequence.
The receiver accepts each of the last 64 receipt sequence numbers once, in any order.
Receipts confirm arrival at the relay endpoint. They do not confirm application processing or renew a binding.

Each session tracks up to 16 original datagrams per direction per second, with at most 16 outstanding.
The first timeout uses the RTT plus the largest of four times the deviation, 25 percent of RTT and 30 ms.
Timeouts range from 60 to 650 ms. A client QUIC v1 Initial can use a second group immediately.
If no receipt arrives, the sender can try a third group after the second path's timeout.
Each datagram expires after 1.4 seconds. The sender skips datagrams that already have an overlap copy.
Health counters include `confirmed`, `repairs`, `repair_bytes` and `receipt_bytes`. The last three counters measure outgoing traffic.

## Address lifecycle

Each hostname has one resolver worker. The worker refreshes every 30 seconds after its previous lookup completes.
There are at most 24 client workers and eight relay workers. A stalled lookup does not block forwarding or another configured entry.
Failed or empty answers retain the last successful result. Each failure produces one error per lookup, with no forwarding-loop retries.
Lookup identities reject late answers. Resolver ordering never identifies a lane.

A and AAAA addresses remain separate lanes in their configured machine group.
The resolver retains both address families before it applies the 32-address limit.
The client allocates addresses across groups before it adds extra source ports.
A newly retained address displaces an extra source-port lane through the replacement reserve.
`max_lanes_per_entry` limits live lanes for each configured entry, including its resolved addresses.
The default of two permits one IPv4 lane and one IPv6 lane for a dual-stack name.
The complete pool remains limited to 24 steady lanes and eight replacement slots.
New addresses require relay authentication, landing authentication, fresh measurements, and a matching selection acknowledgement.

A removed address starts an absolute 60-second drain deadline. Further probes, DNS retries, and authorization renewals cannot extend it.
A working old lane stays available until its replacement qualifies and the acknowledged overlap ends, or until health or drain expiry.
The relay keeps each existing binding on its original landing destination during renewal.
A successful answer can withdraw one address family. That listener rejects new bindings and drains its old destinations without extending their deadlines.
A failed lookup retains the previous answer. Address recovery advances the destination epoch.
Encrypted relay replies report the current destination epoch and the old destination's absolute drain deadline.
A new epoch makes the client prepare a new socket and complete both handshakes before selection.
The client anchors the reported remaining drain time to its request start and never extends an existing deadline.

Wildcard listeners discover actual assigned interface addresses. DNS results never authorize a local source address.
The relay restricts its XDP listener map to addresses assigned on its configured interfaces.
It checks address changes every 100 milliseconds and removes affected forward and reverse bindings.
A lost NAT source requires fresh relay authorization and landing qualification.
A live wildcard landing keeps the application's upstream socket during address replacement, within the existing 60-second session lease.
A different landing process has no replicated session state. Moving to that process can require application reconnection.

## Authentication and NAT

Control packets use XChaCha20-Poly1305 with a shared key, random extended nonces, and separate authenticated contexts for each direction.
Registration requires an authenticated challenge and a response from the observed source tuple.
The server reports that tuple. A changed NAT mapping requires a new challenge and resets the lane score.
Control request sequences and selection generations reject replays. Data cannot renew or migrate a binding.
Bindings expire after 60 seconds without authenticated control.

Business data only has a tuple check at xrelay. QUIC authenticates the payload itself.
A spoofed known tuple can still consume forwarding bandwidth. Delayed data after tuple reuse has no xrelay session identifier.
Shared-key holders trust each other. The XDP entry requires its separate relay key and authenticated source binding.
Unknown source IPs can attempt the rate-limited authenticated handshake, so PPPoE address changes do not require a fixed whitelist.
Random ports and padding do not make traffic invisible. Copies remain observable.

The endpoint only forwards to its configured upstream. It is not an arbitrary UDP proxy.
Pending challenges, bindings, and retained upstream sessions each have a limit of 1024.
The client permits 16 sessions, including the warm spare, and 64 datagrams per pending data queue.

## MTU

`budget` limits the **whole UDP payload**, including any application headers. The default is 1400 bytes.
Both sides must use the same ceiling, from 1280 through 1452.
Both endpoints need this version for per-lane MTU adaptation.
For PPPoE MTU 1492, the ordinary UDP limits are 1464 bytes over IPv4 and 1444 bytes over IPv6.
The 1452-byte configuration ceiling still bounds IPv4 on that path.

Each new binding first qualifies a 1232-byte round-trip baseline. Separate size probes search upward to the configuration ceiling.
The baseline probes measure lane health. A failed upward experiment preserves smaller qualified datagrams and does not restart relay authentication.
A timeout alone does not prove an MTU fault. A subsequent smaller successful probe bounds the next size experiment.
An `EMSGSIZE` error withdraws the affected larger qualification immediately.
One lost large Pong preserves the previous ceiling. Three failed monitors withdraw it, with successful baseline probes between attempts.
A successful large probe clears that separate failure count.
Recovery probes can increase the ceiling again. Idle lanes probe less often, so recovery can take longer.

A Pong has exactly the request length. The next authenticated control reports the qualified ceiling and the last received Pong sequence.
The landing raises qualification only with that specific Pong's receipt. A local withdrawal clears pending Pong evidence.
An unchanged current qualification needs no new handshake. An unsuccessful upward Pong preserves a smaller qualified ceiling.
One-way receipt of a large probe does not qualify downlink traffic.
Authenticated schedules carry per-lane ceilings. Both endpoints also enforce each current binding's qualification, even with an older schedule.
Round-robin and overlap copies use only lanes that can carry the complete datagram.
A large queue head cannot block a later datagram that fits.

At startup, a QUIC v1 Initial can exceed the 1232-byte baseline.
For five seconds after the first visible Initial, the client prefers qualified lanes that fit that datagram.
After this window expires, a different destination connection ID can start a new window on the same UDP socket.
If the current schedule cannot carry an Initial, the client can hold it in the existing 64-datagram queue during this window.
The client still requires a matching schedule acknowledgement and a sufficient payload ceiling before transmission.
This rule requires a visible QUIC v1 Initial header.

If datagrams frequently approach `budget` in either direction, set `prefer_full_mtu` to `true` on the client.
When eligible lanes support the full budget, the client selects only those lanes, even during idle periods.
If none qualifies, smaller lanes remain available. The default is `false`.

Both endpoints disable outer IP fragmentation. They preserve business datagram bytes and boundaries.
If no usable scheduled lane can carry a datagram, the endpoint drops it and increments `oversize`.
The relay cannot fragment or rewrite an encrypted application datagram. A large application datagram does not recover transparently.
The application must reduce its datagram size or use another path.
The path must carry a QUIC Initial datagram of at least 1200 bytes plus any outer application headers.
A path below that requirement needs an application or configuration change.

The QUIC test helper uses a 1280-byte initial QUIC datagram ceiling by default. IPv6 MTU1280 carries only 1232 UDP payload bytes.
The MTU tests explicitly set `XRELAY_TEST_PACKET_SIZE=1200` in both test applications for that path.
This sets `InitialPacketSize=1200` and `DisablePathMTUDiscovery=true` in the QUIC helper.
The fixed application ceiling permits small datagrams throughout a live decrease.
An Initial size of 1200 alone does not prevent later PMTUD growth or a live stall.

`tests/path-mtu.sh` exercises MTU1492 IPv4 and IPv6, IPv6 MTU1280, and a live 1492-to-1280-to-1492 transition.
It uses three private namespaces, an authenticated XDP relay, exact UDP echoes, real QUIC transfers, and fragment captures.
The client has no direct route to the landing.
These veth links reproduce IP MTU limits. They do not establish a PPPoE protocol session.
The [isolated test procedure](#isolated-verification) includes this test.

## Verification

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked
cargo build --locked --examples
python3 tests/deployment.py
python3 tests/integration.py
python3 tests/grouped.py
```

Unprivileged process tests use a private authenticated userspace relay fixture.
That fixture is test code. Production has no direct or unauthenticated compatibility path.
The process tests check unbound rejection, payload identity, session isolation, stable upstream peers, two-way group rotation, and group failure.
They also check IPv4/IPv6 group identity and duplicate suppression.
The unit tests cover protocol authentication, replay handling, NAT rebinding, probe failure, delayed acknowledgements, and pool behavior.

Build the separate QUIC verification tool with a user-space Go installation:

```sh
(cd tests/quic && CGO_ENABLED=0 go build -o quic-probe .)
```

Run the local process test with the QUIC probe:

```sh
XRELAY_QUIC="$PWD/tests/quic/quic-probe" python3 tests/grouped.py
```

This test verifies a 16 MiB QUIC stream during a group failure. It uses synthetic local socket paths.
The authenticated XDP namespace procedure appears below. It requires a disposable Linux guest.

For a cross-host synthetic comparison, run `tests/scenarios.py echo` behind an xrelay landing and authenticated relay.
On the client host, run:

```sh
python3 tests/scenarios.py run --binary /path/to/xrelay --key /path/to/key \
  --relay-key /path/to/relay-key --server RELAY_IP:443 --output /path/to/results
```

The harness uses seeded loss and delay, waits for qualified lanes, and checks NAT rebinding, MTU fallback, and a 400ms RTT.
It also checks source port exploration, idle probe frequency, pool shrinkage, and idle resume.
Add `--server6 '[IPV6]:443'` to check separate IPv4 and IPv6 lanes.
Long remote runs belong in tmux. JSON logs expose lane creation, observed mappings, probes, schedules, exclusion reasons, and counters.
`raw_rtt_ms` records each probe sample. `rtt_ms` records its EWMA. These values measure control round trips, not HTTP latency.

The tests do not measure production throughput, ECMP diversity, or Internet path quality.
Process restart recreates upstream sockets, so existing QUIC sessions can require reconnection.

With a remote QUIC probe server behind xrelay, run `tests/quic_paths.py` with `--binary`, `--key`, `--quic`, `--relay-key`, `--server`, `--server6`, and `--output`.
This harness checks adaptive selection, a single-group limit, and a live mapping change during one 16 MiB QUIC stream.

## Authenticated XDP entry

The `relay` role forwards UDP traffic from authenticated clients to a fixed landing.
Its Rust process decrypts relay control packets. Its XDP program forwards admitted business datagrams without extra bytes.
Each admission binds the client tuple, received local address, and interface to one landing destination.
The forward BPF key includes the authenticated ingress interface.
The reverse key includes the landing IP and port, relay source IP, and allocated NAT port.
Its interface field is zero because a bound socket reserves the NAT address and port.
The reverse value retains the client interface. FIB output lookup uses that interface and its neighbor table for replies.
Renewal or expiry on another ingress interface cannot replace or remove this binding.
Linux selects each NAT port from the host's ephemeral range and excludes reserved ports.

Relay control uses the separate 32-byte key in the client's `relay_key_file`.
This key applies to every configured entry. Use relay entries throughout that client configuration.
Each lane completes relay authentication before landing authentication. Both handshakes use the same lane socket and relay port.
The landing retains its own application key and existing upstream configuration.

On each relay, create `/etc/xrelay/relay.json`. Replace the interface name, landing hostname, and monthly byte limit:

```json
{
  "key_file": "/etc/xrelay/relay.key",
  "object": "/opt/xrelay/relay.o",
  "pin_directory": "/sys/fs/bpf/xrelay",
  "interfaces": ["eth0"],
  "endpoints": [
    {
      "listen": "0.0.0.0:5443",
      "upstream": "landing.example.net:443"
    },
    {
      "listen": "[::]:5443",
      "upstream": "landing.example.net:443"
    }
  ],
  "quota_command": [
    "/opt/xrelay/quota-check.py", "--interfaces", "eth0",
    "--limit-bytes", "1500000000000"
  ]
}
```

Match each relay `listen` port to the corresponding client entry. Match each `upstream` port to a landing listener.
These ports can differ. XDP matches the destination address and port together.
The resolver selects a landing address in the listener's IP family.
Without `source`, the route selects an assigned source address on a configured interface.
The optional `source` pins an assigned address in the listener's family. An unavailable pinned address rejects new bindings.
A relay can use one interface for both directions.
Attach XDP to every interface that receives client or landing packets.
The process requires root, a mounted bpffs, `bpftool`, `ip`, and `timeout` in its PATH.
The driver must support native XDP, multi-buffer XDP, and XDP redirect. If an interface already has an XDP program, startup fails.

Build the [Rust binary and BPF object](#service-setup-health-and-cleanup) together because they share a map ABI.
Use a pin path without periods. Some versions of libbpf change `.` to `_` in the path.

Configure routes, neighbors, and IPv4/IPv6 forwarding before startup. The process does not change host routing or firewall rules.
FIB lookup enforces the route, forwarding setting, and output MTU. Unresolved neighbors cause packet loss until normal neighbor discovery completes.
Control replies and an empty UDP packet to the landing for each new binding refresh neighbor state.
The program decrements TTL or hop limit and updates IP and UDP checksums.
It handles ordinary Ethernet, IPv4 without options, and IPv6 without extension headers.
The `xdp.frags` program permits large unrelated packets on interfaces with jumbo MTUs.
Only admitted relay packets require a complete linear payload. Unrelated multi-buffer packets pass to the normal network stack.
Fragmented traffic cannot use its forwarding maps. The relay accepts UDP payloads up to 1452 bytes.
Existing TCP services and unrelated UDP ports, including 8443, retain their normal network path.

Fresh relay authentication grants 60 seconds. Clients refresh after 30 seconds and stop using authorization after 55 seconds.
Three missed landing probes restart relay authentication and landing qualification.
A confirmation retry can repeat `Ready` for ten seconds. It cannot extend a binding.
The daemon sends `Ready` only after both BPF map entries exist.
Encrypted Hello timestamps require client and relay clocks within ten seconds.
A bounded nonce cache prevents a captured Hello from consuming many source tuples or replacing a fresh challenge.
Shared-key holders remain trusted. Business payload authentication remains the QUIC application's responsibility.

The clear eight-byte relay discriminator is `00 58 52 4c 59 01 00 00`.
Only successfully decrypted control packets count as relay control.
An admitted payload that starts with these bytes uses the reserved socket for unchanged forwarding.
This rare userspace path also checks authorization expiry and the quota deadline.

DNS resolution runs every 30 seconds. A failure retains the last successful address and emits a diagnostic.
A fresh tuple uses the current destination. Renewal keeps an existing tuple on its original destination until its absolute drain deadline or expiry.
A blocked resolver worker does not stop control progress. The independent kernel deadline bounds authorization after a daemon failure.

The quota command is mandatory. Exit status zero grants a three-second kernel deadline.
The daemon invokes it once per second, with a two-second process timeout. Any error closes forwarding.
The supplied Python 3 helper reads the current calendar month's RX+TX bytes from vnStat.
It checks `iptables-save` and `ip6tables-save` for a jump from INPUT, OUTPUT, or FORWARD to a quota chain with a DROP rule.
The default chain is `TRAFFIC_BLOCK`. For another chain, append `"--block-chain", "MONTHLY"` to `quota_command` and replace `MONTHLY` with its name.
Missing interfaces, missing monthly records, stale counters, parse failures, and command failures close the gate.
Its default freshness limit is 900 seconds. Set vnStat's update and save intervals below this limit.
At month rollover, forwarding stays closed until vnStat provides the new month's record.
The helper only reads counters and firewall rules.

Before production use, verify that the actual driver includes XDP traffic in the interface counters read by vnStat.
The isolated veth tests do not establish virtio or provider billing behavior.
`relay_stats.wire_bytes` counts XDP ingress plus egress bytes, including Ethernet headers, before redirect completion.
It excludes the rare userspace collision path. It is diagnostic and is never added to vnStat totals.

SIGINT and SIGTERM close the gate, detach only the program owned by this process, and remove its BPF pins.
A crash leaves the attachment and pins in place. The kernel closes forwarding within three seconds.
Startup takes an exclusive process lock and checks the saved program, map IDs, interface identities, and exact pin set.
It closes the old gate and removes only verified owned attachments before it loads fresh empty maps.
Every client tuple then needs fresh relay authentication and landing qualification.
Unknown pins, missing ownership metadata, changed map IDs, and foreign attachments cause startup to fail without detaching them.
The loaded map types, key sizes, value sizes, and capacities must match the userspace ABI before attachment and gate opening.
The flow key has 44 bytes and includes the authenticated ingress interface. The listener key has 24 bytes and includes the UDP port.
Runtime ownership metadata resides outside bpffs and survives service restarts.
If loading stops before ownership metadata exists, startup refuses that incomplete pin set. Inspect it before manual cleanup.

## Service setup, health, and cleanup

Use one template for the `client`, `server`, and `relay` instances. Configuration resides at `/etc/xrelay/ROLE.json`.
The client and landing share the application key. Each client and relay share the separate relay key.
Restrict both key files and all configuration files to their service owner.
The relay defaults to `/run/xrelay-relay` for its lock and ownership record.
An explicit `runtime_directory` must remain available across restarts and match the service's writable paths.
The template uses `RuntimeDirectoryPreserve=yes`, so systemd does not remove ownership records during crash recovery.
Do not remove the lock file while a relay runs. The relay keeps the same lock inode across clean stops.

Install the package from the [quick start](../README.md#quick-start) or build from source.
For a source build, install Rust, GCC, Clang with BPF support, and Linux headers on each host.
Run these commands from the repository root:

```sh
cargo build --release --locked --bin xrelay
clang -O2 -g -target bpf -I"/usr/include/$(gcc -dumpmachine)" \
  -c bpf/relay.c -o target/release/relay.o
sudo ./xrelayctl setup target/release
```

Setup installs the binary, object, quota helper, controller, and one systemd template.
It reloads systemd and starts no service. It does not configure routes, firewall rules, bpffs, or quotas.
Place the configuration and keys before starting the required role on each host:

```sh
sudo systemctl enable --now xrelay@server.service
sudo systemctl enable --now xrelay@relay.service
sudo systemctl enable --now xrelay@client.service
```

These commands belong on their respective hosts. They are not a three-role installation on the client.
The template starts each role with an empty session table after a restart.
`ExecStopPost` runs the same owned cleanup path after normal exit or a crash.
If cleanup refuses foreign state, inspect the service journal. It never forcibly replaces the attachment.
Use the same controller for service health:

```sh
sudo /opt/xrelay/xrelayctl health client
sudo /opt/xrelay/xrelayctl health server
sudo /opt/xrelay/xrelayctl health relay
```

To stop a relay and check for leftover pins, run:

```sh
sudo systemctl stop xrelay@relay.service
sudo /opt/xrelay/xrelayctl cleanup relay
```

Health rejects inactive services and snapshots older than 15 seconds.
Client and landing snapshots report selected group indices, active lanes, and duplicate/error counters.
`effective_mtu` gives the minimum current payload ceiling across selected primary lanes.
Relay health reports active bindings, the quota gate, denied packets, and forwarding errors.
Snapshots contain no keys, control tokens, or business payloads.
The service journal retains the detailed schedule and path measurements.
A process restart recreates upstream sockets. Existing QUIC sessions can require reconnection.

### Isolated verification

Use a disposable Linux guest with the source build tools, Go, `bpftool`, `ip`, `ethtool`, `tcpdump`, `unshare`, and Python 3.
The [XDP runner](../scripts/test-xdp.sh) builds the probes and starts each suite in private mount and network namespaces.

| Suite | Checks |
| --- | --- |
| `xdp-netns` | Authentication, quota transitions, UDP 443 and 5443 to 9443, and a 4 MiB QUIC stream |
| `interface-ownership` | Independent authorization and expiry on two ingress interfaces |
| `address-lifecycle` | Address and DNS changes, failed lookups, and a stable upstream socket |
| `address-lifecycle client-source` | IPv4 and IPv6 client source replacement |
| `path-mtu` | Live MTU changes, fragment captures, and QUIC transfers |
| `lifecycle` | Restart, locking, foreign pins, quota failure, and unrelated UDP 8443 traffic |

On the guest, run this command from the repository root:

```sh
bash scripts/test-xdp.sh
```

The runners refuse host mount and network namespaces. Cleanup removes test processes, namespaces, XDP attachments, and the private bpffs mount.
The directory retains the logs. For `lifecycle`, an optional incompatible `old-relay.o` in that directory tests ABI rejection before attachment.
On a disposable guest, `XRELAY_TEST_SYSTEMD=1` in the inner shell adds a temporary systemd unit to the `lifecycle` test.
It checks automatic restart and stop cleanup.
Run `python3 tests/quota_check.py` to check missing counters, stale counters, month rollover, and firewall quota state.
These synthetic namespace tests establish correctness. They do not measure provider billing, production drivers, or Internet path quality.
