#!/usr/bin/env bash
set -euo pipefail
umask 022
version=${1:?usage: release.sh VERSION [OUTPUT_DIR]}
root=$(cd "$(dirname "$0")/.." && pwd)
output=${2:-$root/dist}
deb_version=${version/-/\~}
dpkg --validate-version "$deb_version"
mkdir -p "$output"
output=$(realpath "$output")
cd "$root"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct HEAD)}
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export CARGO_PROFILE_RELEASE_STRIP=symbols
cargo build --locked --release --bin xrelay \
    --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl

prefix="$output/xrelay_$version"
clang -O2 -g -target bpfel -I"/usr/include/$(gcc -dumpmachine)" \
    -fdebug-prefix-map="$root"=. -c bpf/relay.c -o "${prefix}_relay.o"
for arch in amd64 arm64; do
    case "$arch" in
        amd64) target=x86_64 ;;
        arm64) target=aarch64 ;;
    esac
    binary="${prefix}_linux_$arch"
    install -m755 "${CARGO_TARGET_DIR:-target}/$target-unknown-linux-musl/release/xrelay" "$binary"
    if readelf -l "$binary" | grep INTERP; then
        echo "$binary needs a dynamic loader" >&2
        exit 1
    fi
    stage=$(mktemp -d "$output/.package-$arch-XXXXXXXX")
    chmod 755 "$stage"
    install -d -m700 "$stage/etc/xrelay"
    install -Dm755 "$binary" "$stage/opt/xrelay/xrelay"
    install -m755 xrelayctl quota-check.py "$stage/opt/xrelay/"
    install -m644 "${prefix}_relay.o" "$stage/opt/xrelay/relay.o"
    install -Dm644 xrelay@.service "$stage/usr/lib/systemd/system/xrelay@.service"
    install -Dm644 LICENSE "$stage/usr/share/doc/xrelay/copyright"
    install -Dm755 packaging/prerm "$stage/DEBIAN/prerm"
    cat > "$stage/DEBIAN/control" <<EOF
Package: xrelay
Version: $deb_version
Architecture: $arch
Maintainer: breakertt <17745432+breakertt@users.noreply.github.com>
Section: net
Priority: optional
Installed-Size: $(du -sk "$stage" | cut -f1)
Depends: python3, iproute2, systemd
Suggests: bpftool, vnstat, iptables
Homepage: https://github.com/breakertt/xrelay
Description: Authenticated multipath UDP forwarding for QUIC
 Includes the client, XDP relay and server with a systemd template.
EOF
    dpkg-deb --root-owner-group -Zxz --build "$stage" "${prefix}_${arch}.deb"
done
cd "$output"
sha256sum xrelay_"$version"_* > SHA256SUMS
