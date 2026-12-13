#!/usr/bin/env bash
# Run only inside a private mount and network namespace, with an outer timeout.
set -euo pipefail
[[ $EUID == 0 && $# -ge 1 && $# -le 2 ]] || { echo 'usage: address-lifecycle.sh WORKDIR [client-source]'; exit 2; }
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" &&
   $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" &&
   $(findmnt -n -o PROPAGATION /) == private ]] || {
    echo 'refuse: a private mount namespace and a private network namespace are required' >&2
    exit 2
}
work=$(realpath "$1")
client="xlc-$$"; relay="xlr-$$"; landing="xls-$$"
namespaces=()
cleanup() {
    rc=$?; trap - EXIT
    for ns in "${namespaces[@]}"; do
        mapfile -t owned < <(ip netns pids "$ns")
        if ((${#owned[@]})); then kill -TERM "${owned[@]}" 2>/dev/null || true; fi
    done
    sleep 1
    for ns in "${namespaces[@]}"; do
        mapfile -t owned < <(ip netns pids "$ns")
        if ((${#owned[@]})); then kill -KILL "${owned[@]}" 2>/dev/null || true; fi
        ip netns del "$ns"
    done
    if mountpoint -q "$work/bpf"; then umount "$work/bpf"; fi
    echo "exit=$rc results=$work"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for ns in "$client" "$relay" "$landing"; do ip netns add "$ns"; namespaces+=("$ns"); ip -n "$ns" link set lo up; done
ip -n "$client" link add cr type veth peer name rc netns "$relay"
ip -n "$relay" link add rs type veth peer name sr netns "$landing"
# Each replacement must survive removal of the old primary in the same /24.
for spec in "$client cr 10.241.0.2 fd42:241::2" "$relay rc 10.241.0.1 fd42:241::1" "$relay rs 10.242.0.1 fd42:242::1" "$landing sr 10.242.0.2 fd42:242::2"; do
    read -r ns dev ip4 ip6 <<< "$spec"
    ip netns exec "$ns" sysctl -qw "net.ipv4.conf.$dev.promote_secondaries=1"
    ip -n "$ns" addr add "$ip4/24" dev "$dev"
    ip -n "$ns" -6 addr add "$ip6/64" dev "$dev" nodad
    ip -n "$ns" link set "$dev" mtu 9000 up
    ip netns exec "$ns" ethtool -K "$dev" tx off
 done
for spec in "$relay rc 10.241.0.10 fd42:241::10" "$landing sr 10.242.0.3 fd42:242::3"; do
    read -r ns dev ip4 ip6 <<< "$spec"
    ip -n "$ns" addr add "$ip4/24" dev "$dev"
    ip -n "$ns" -6 addr add "$ip6/64" dev "$dev" nodad
 done
ip netns exec "$relay" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
if [[ ${2:-} == client-source ]]; then
    python3 "$work/tests/address_lifecycle.py" "$work" "$client" "$relay" "$landing" client-source
    exit
fi
mkdir "$work/bpf"
mount -t bpf bpf "$work/bpf"
cat > "$work/pass.c" <<'C'
#include <linux/bpf.h>
__attribute__((section("xdp.frags"),used)) int pass(struct xdp_md *ctx) { return XDP_PASS; }
__attribute__((section("license"),used)) char pass_license[]="GPL";
C
clang -O2 -g -target bpf -I"/usr/include/$(gcc -dumpmachine)" -c "$work/pass.c" -o "$work/pass.o"
ip -n "$client" link set cr xdpdrv obj "$work/pass.o" sec xdp.frags
ip -n "$landing" link set sr xdpdrv obj "$work/pass.o" sec xdp.frags
printf '127.0.0.1 localhost\n' > "$work/hosts"
printf 'nameserver 10.241.0.254\noptions timeout:5 attempts:2\n' > "$work/resolv.conf"
printf 'hosts: files dns\n' > "$work/nsswitch.conf"
mount --bind "$work/hosts" /etc/hosts
mount --bind "$work/resolv.conf" /etc/resolv.conf
mount --bind "$work/nsswitch.conf" /etc/nsswitch.conf
python3 "$work/tests/address_lifecycle.py" "$work" "$client" "$relay" "$landing"
