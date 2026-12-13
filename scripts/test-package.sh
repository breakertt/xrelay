#!/usr/bin/env bash
# Use a disposable systemd runner with no existing xrelay installation.
set -euo pipefail
package=$(realpath "${1:?usage: test-package.sh PACKAGE.deb}")
for path in /etc/xrelay /opt/xrelay /{etc,usr/lib}/systemd/system/xrelay@.service; do
    if [[ -e "$path" ]]; then
        echo "Refusing to replace $path" >&2
        exit 1
    fi
done
(cd "$(dirname "$package")" && sha256sum -c SHA256SUMS)
sudo dpkg -i "$package"
sudo systemctl daemon-reload
sudo systemd-analyze verify xrelay@server.service
test "$(stat -c %a /etc/xrelay)" = 700
sudo python3 - <<'PY'
import json, os, pathlib
os.umask(0o077)
root = pathlib.Path('/etc/xrelay')
key = root / 'server.key'
key.write_bytes(os.urandom(32))
(root / 'server.json').write_text(json.dumps(dict(
    key_file=str(key), listen=['127.0.0.1:7443'], upstream='127.0.0.1:8443')))
PY
sudo systemctl enable --now xrelay@server.service
timeout 20 sudo bash -c 'until /opt/xrelay/xrelayctl health server; do sleep 1; done'
config=$(sudo sha256sum /etc/xrelay/server.json /etc/xrelay/server.key)
sudo dpkg -i "$package"
sudo systemctl is-active --quiet xrelay@server.service
sudo dpkg --remove xrelay
if systemctl is-active --quiet xrelay@server.service; then exit 1; fi
test "$(sudo sha256sum /etc/xrelay/server.json /etc/xrelay/server.key)" = "$config"
