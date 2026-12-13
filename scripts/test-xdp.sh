#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked --release --bins --examples
(cd tests/quic && CGO_ENABLED=0 go build -o quic-probe .)
clang -O2 -g -target bpf -I"/usr/include/$(gcc -dumpmachine)" \
    -c bpf/relay.c -o target/release/relay.o

run() {
    local work
    work=$(mktemp -d /var/tmp/xrelay-XXXXXXXX)
    echo "$1: $work"
    ln -s "$PWD/tests" "$work/tests"
    install -m755 target/release/xrelay target/release/examples/*_probe \
        target/release/examples/relay_fixture tests/quic/quic-probe "$work/"
    install -m644 target/release/relay.o "$work/"
    sudo timeout -k 10 360 unshare --mount --net --propagation private bash -ec '
        mount -t tmpfs tmpfs /run
        mkdir -p /run/netns
        resolver=$(realpath -m /etc/resolv.conf)
        case "$resolver" in
            /run/*) mkdir -p "$(dirname "$resolver")"; touch "$resolver" ;;
        esac
        exec bash "$1/tests/$2.sh" "$1" "${@:3}"
    ' bash "$work" "$@"
}

# Each suite owns its mounts, network namespaces and working directory.
pids=()
for suite in address-lifecycle path-mtu xdp-netns lifecycle interface-ownership; do
    run "$suite" &
    pids+=("$!")
done
run address-lifecycle client-source &
pids+=("$!")
status=0
for pid in "${pids[@]}"; do
    wait "$pid" || status=1
done
exit "$status"
