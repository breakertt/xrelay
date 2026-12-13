# QUIC verification tool

Build a static test binary with a user-space Go installation:

```sh
CGO_ENABLED=0 go build -o quic-probe .
```

Start the server, then run the client:

```sh
./quic-probe server 127.0.0.1:9443
./quic-probe client 127.0.0.1:9443 4194304
```

The client verifies exact echo bytes and reports their SHA-256 hash.
The default transfer is 4 MiB. Each connection has a 60-second timeout.
The temporary certificate and disabled client certificate verification are for isolated tests only.

The default Initial packet size and lower limit are 1280 bytes.
For an explicit fixed application ceiling, set `XRELAY_TEST_PACKET_SIZE=1200` for both the server and the client.
This sets `InitialPacketSize=1200` and `DisablePathMTUDiscovery=true`.
This setting permits QUIC on an IPv6 MTU1280 path, which carries at most 1232 UDP payload bytes.
The helper accepts fixed ceilings from 1200 through 1452 bytes.
An Initial size of 1200 with PMTUD still enabled can grow larger and stall after a live MTU decrease.

The fixed ceiling applies only to this test tool.

For optional live stream progress, set `XRELAY_TEST_PROGRESS=1` on the test client.
The verifier emits `verified_bytes` JSON to stderr after each additional 128KiB of correct stream data.
Other cases keep their single JSON result on stdout.
