#!/usr/bin/env bash
# Isolated same-tuple, different-interface ownership test, with real L2 peers.
set -euo pipefail
[[ $EUID == 0 && $# == 1 ]] || exit 2
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" &&
   $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" &&
   $(findmnt -n -o PROPAGATION /) == private ]] || { echo 'refuse: private mount/net namespaces required' >&2; exit 2; }
work=$(realpath "$1")
a="xia-$$"; b="xib-$$"; relay="xir-$$"; landing="xis-$$"; namespaces=()
cleanup() {
    rc=$?; trap - EXIT
    for ns in "${namespaces[@]}"; do mapfile -t owned < <(ip netns pids "$ns"); if ((${#owned[@]})); then kill -TERM "${owned[@]}" 2>/dev/null || true; fi; done
    sleep 1
    for ns in "${namespaces[@]}"; do
        mapfile -t owned < <(ip netns pids "$ns"); if ((${#owned[@]})); then kill -KILL "${owned[@]}" 2>/dev/null || true; fi
        ip netns del "$ns"
    done
    umount "$work/bpf"
    echo "exit=$rc results=$work"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$work/bpf"; mount -t bpf bpf "$work/bpf"
for ns in "$a" "$b" "$relay" "$landing"; do ip netns add "$ns"; namespaces+=("$ns"); ip -n "$ns" link set lo up; done
ip -n "$a" link add ca type veth peer name ra netns "$relay"
ip -n "$b" link add cb type veth peer name rb netns "$relay"
ip -n "$relay" link add rs type veth peer name sr netns "$landing"
for spec in "$a ca 10.241.0.2 fd42:241::2" "$b cb 10.241.0.2 fd42:241::2" "$relay ra 10.241.0.1 fd42:241::1" "$relay rb 10.241.0.1 fd42:241::1" "$relay rs 10.242.0.1 fd42:242::1" "$landing sr 10.242.0.2 fd42:242::2"; do
    read -r ns dev ip4 ip6 <<< "$spec"
    ip -n "$ns" addr add "$ip4/24" dev "$dev"
    ip -n "$ns" -6 addr add "$ip6/64" dev "$dev" nodad
    ip -n "$ns" link set "$dev" mtu 9000 up
    ip netns exec "$ns" ethtool -K "$dev" tx off >/dev/null
 done
ip netns exec "$relay" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.ra.rp_filter=0 net.ipv4.conf.rb.rp_filter=0
cat > "$work/pass.c" <<'C'
#include <linux/bpf.h>
__attribute__((section("xdp.frags"),used)) int pass(struct xdp_md *ctx) { return XDP_PASS; }
__attribute__((section("license"),used)) char pass_license[]="GPL";
C
clang -O2 -g -target bpf -I"/usr/include/$(gcc -dumpmachine)" -c "$work/pass.c" -o "$work/pass.o"
for spec in "$a ca" "$b cb" "$landing sr"; do read -r ns dev <<< "$spec"; ip -n "$ns" link set "$dev" xdpdrv obj "$work/pass.o" sec xdp.frags; done
python3 "$work/tests/interface_ownership.py" "$work" "$a" "$b" "$relay" "$landing"
