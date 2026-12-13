#!/usr/bin/env bash
# Synthetic isolated namespaces; never attach to the VM uplink.
set -euo pipefail
umask 077
[[ $EUID == 0 && $# == 1 ]] || { echo 'usage: sudo xdp-netns.sh WORKDIR'; exit 2; }
work=$(realpath "$1")
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" &&
   $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" &&
   $(findmnt -n -o PROPAGATION /) == private ]] || { echo 'refuse: private mount/net namespaces required' >&2; exit 2; }
export PATH="${BPFTOOL_DIRECTORY:-$work}:$PATH"
run="$work/run-$(date -u +%Y%m%dT%H%M%S)-$$"
mkdir "$run"
mkdir "$run/bpf"
mount -t bpf bpf "$run/bpf"
client="xrc-$$"; relay="xrr-$$"; server="xrs-$$"
namespaces=(); pids=()
cleanup() {
    rc=$?; trap - EXIT
    ip netns exec "$relay" bpftool -j map dump pinned "$run/bpf/relay/maps/stats" > "$run/stats-final.json" 2>/dev/null || true
    ip netns exec "$relay" bpftool -j map dump pinned "$run/bpf/relay/maps/flows" > "$run/flows-final.json" 2>/dev/null || true
    for pid in "${pids[@]}"; do kill -CONT "$pid" 2>/dev/null || true; kill -TERM "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
    for ns in "${namespaces[@]}"; do ip netns del "$ns"; done
    umount "$run/bpf"
    echo "exit=$rc results=$run"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for ns in "$client" "$relay" "$server"; do ip netns add "$ns"; namespaces+=("$ns"); ip -n "$ns" link set lo up; done
ip -n "$client" link add cr type veth peer name rc netns "$relay"
ip -n "$relay" link add rs type veth peer name sr netns "$server"
for spec in "$client cr 10.241.0.2 fd42:241::2" "$relay rc 10.241.0.1 fd42:241::1" "$relay rs 10.242.0.1 fd42:242::1" "$server sr 10.242.0.2 fd42:242::2"; do
    read -r ns dev ip4 ip6 <<< "$spec"
    ip -n "$ns" addr add "$ip4/24" dev "$dev"
    ip -n "$ns" -6 addr add "$ip6/64" dev "$dev" nodad
    ip -n "$ns" link set "$dev" mtu 9000 up
 done
ip -n "$client" addr add 10.241.0.3/24 dev cr
ip -n "$client" addr add 10.241.0.9/24 dev cr
ip -n "$relay" addr add 10.241.0.10/24 dev rc
ip netns exec "$client" ethtool -K cr tx off
ip netns exec "$server" ethtool -K sr tx off
ip netns exec "$relay" ethtool -K rc tx off
ip netns exec "$relay" ethtool -K rs tx off
ip netns exec "$relay" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
cat > "$run/pass.c" <<'C'
#include <linux/bpf.h>
__attribute__((section("xdp.frags"),used)) int pass(struct xdp_md *ctx) { return XDP_PASS; }
__attribute__((section("license"),used)) char pass_license[]="GPL";
C
clang -O2 -g -target bpf -I"/usr/include/$(gcc -dumpmachine)" -c "$run/pass.c" -o "$run/pass.o"
ip -n "$client" link set cr xdpdrv obj "$run/pass.o" sec xdp.frags
ip -n "$server" link set sr xdpdrv obj "$run/pass.o" sec xdp.frags
head -c 32 /dev/urandom > "$run/key"
printf 'allow\n' > "$run/gate"
python3 - "$run" "$work" "$$" <<'PY'
import json,sys
from pathlib import Path
r,w=sys.argv[1:3]
endpoints=[
    dict(listen='10.241.0.1:443',source='10.242.0.1',upstream='10.242.0.2:443'),
    dict(listen='[fd42:241::1]:5443',source='fd42:242::1',upstream='[fd42:242::2]:9443'),
    dict(listen='10.241.0.10:5443',source='10.241.0.10',upstream='10.241.0.9:9443'),
]
Path(r+'/relay.json').write_text(json.dumps(dict(key_file=r+'/key',object=w+'/relay.o',
    pin_directory=r+'/bpf/relay',interfaces=['rc','rs'],runtime_directory=r+'/owner',
    quota_command=['grep','-qx','allow',r+'/gate'],endpoints=endpoints)))
PY
cat > "$run/echo.py" <<'PY'
import socket,selectors,sys
sel=selectors.DefaultSelector()
addresses = [(socket.AF_INET,'10.241.0.9',9443)] if len(sys.argv)>1 else [(socket.AF_INET,'10.242.0.2',443),(socket.AF_INET6,'fd42:242::2',9443)]
for family,ip,port in addresses:
    s=socket.socket(family,socket.SOCK_DGRAM);s.bind((ip,port));sel.register(s,selectors.EVENT_READ)
while True:
    for key,_ in sel.select():
        data,peer=key.fileobj.recvfrom(65535)
        if data:key.fileobj.sendto(data,peer)
PY
ip netns exec "$server" python3 "$run/echo.py" > "$run/echo.log" 2>&1 & pids+=("$!")
ip netns exec "$relay" "$work/xrelay" relay "$run/relay.json" > "$run/relay.log" 2>&1 & daemon=$!; pids+=("$daemon"); echo "$daemon" > "$run/pid"
ip netns exec "$client" python3 "$run/echo.py" hairpin > "$run/hairpin-echo.log" 2>&1 & pids+=("$!")
sleep 1
kill -0 "$daemon"
ip netns exec "$server" tcpdump -lni sr -vv udp > "$run/capture.log" 2>&1 & pids+=("$!")
# Two clients share source port but have distinct source IP addresses.
ip netns exec "$client" "$work/relay_probe" 10.241.0.1:443 "$run/key" 10.241.0.2:40000 > "$run/ipv4.log"
ip netns exec "$client" "$work/relay_probe" 10.241.0.1:443 "$run/key" 10.241.0.3:40000 > "$run/same-port.log"
ip netns exec "$client" "$work/relay_probe" '[fd42:241::1]:5443' "$run/key" '[fd42:241::2]:40000' > "$run/ipv6.log"
ip netns exec "$client" "$work/relay_probe" 10.241.0.10:5443 "$run/key" 10.241.0.2:40002 > "$run/hairpin.log"
python3 "$(dirname "$0")/unrelated-port.py" "$relay" "$client" "$run/gate" > "$run/unrelated-port.log"
ip netns exec "$client" "$work/relay_probe" 10.241.0.1:443 "$run/key" 10.241.0.2:40001 "$run/gate" "$run/pid" > "$run/lifecycle.log"
kill -TERM "${pids[0]}"; wait "${pids[0]}" || true
head -c 32 /dev/urandom > "$run/landing-key"
python3 - "$run" <<'PYCFG'
import json,sys
from pathlib import Path
r=sys.argv[1]
Path(r+'/landing.json').write_text(json.dumps(dict(key_file=r+'/landing-key',listen=['10.242.0.2:443','[fd42:242::2]:9443'],upstream='127.0.0.1:24445',budget=1400)))
Path(r+'/client.json').write_text(json.dumps(dict(key_file=r+'/landing-key',relay_key_file=r+'/key',listen='127.0.0.1:24440',groups=[dict(name='relay-a',entries=['10.241.0.1:443','[fd42:241::1]:5443'])],max_lanes_per_entry=1,budget=1400)))
PYCFG
ip netns exec "$server" "$work/quic-probe" server 127.0.0.1:24445 > "$run/quic-server.log" 2>&1 & pids[0]=$!
ip netns exec "$server" "$work/xrelay" server "$run/landing.json" > "$run/landing.log" 2>&1 & pids+=("$!")
ip netns exec "$client" "$work/xrelay" client "$run/client.json" > "$run/client.log" 2>&1 & pids+=("$!")
sleep 3
ip netns exec "$client" "$work/quic-probe" client 127.0.0.1:24440 4194304 > "$run/quic-client.log"
python3 - "$run/quic-client.log" <<'PYCHECK'
import json,sys
results=[json.loads(line) for line in open(sys.argv[1])]
assert len(results)==1 and results[0]['bytes']==4194304 and len(results[0]['sha256'])==64, results
print('PASS actual client/landing QUIC 4194304 bytes',results[0]['sha256'])
PYCHECK
ip netns exec "$relay" bpftool -j map dump pinned "$run/bpf/relay/maps/stats" > "$run/stats.json"
kill -TERM "$daemon"; wait "$daemon"; unset 'pids[1]'
[[ ! -e $run/bpf/relay ]]
ip -n "$relay" -j link show > "$run/links-after.json"
python3 - "$run/links-after.json" <<'PY'
import json,sys
assert all(not i.get('xdp',{}).get('attached') for i in json.load(open(sys.argv[1])))
PY
cat "$run/ipv4.log" "$run/same-port.log" "$run/ipv6.log" "$run/hairpin.log" "$run/lifecycle.log" "$run/unrelated-port.log"
echo 'PASS XDP namespaces, map counters, SIGTERM detach and pin cleanup'
