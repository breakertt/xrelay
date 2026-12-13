#!/usr/bin/env python3
"""Process checks with real sockets. Generic UDP explicitly disables duplicate suppression."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from relay_fixture import AuthenticatedRelay
from scenarios import Relay

BINARY = Path(os.environ.get('XRELAY_BIN', Path(__file__).resolve().parents[1] / 'target/debug/xrelay'))


def udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    sock.settimeout(0.1)
    return sock


def address(sock):
    host, port = sock.getsockname()
    return f'{host}:{port}'


class Forwarding(unittest.TestCase):
    def test_reconnect_uses_replenished_warm_session(self):
        with tempfile.TemporaryDirectory(prefix='xrelay-integration-') as temp:
            root = Path(temp)
            key = root / 'key'
            key.write_bytes(os.urandom(32))
            upstream = udp()
            listen = udp()
            remote = address(listen)
            listen.close()
            authenticated = AuthenticatedRelay(remote)
            relay = Relay(authenticated.address, seed=91)
            local = udp()
            entry = address(local)
            local.close()
            received = []
            stop = threading.Event()

            def echo():
                while not stop.is_set():
                    try:
                        data, peer = upstream.recvfrom(65535)
                        received.append((data, peer))
                        upstream.sendto(data, peer)
                    except socket.timeout:
                        pass
            worker = threading.Thread(target=echo)
            worker.start()
            processes = []
            logs = []
            try:
                for role, config in [
                    ('server', dict(key_file=str(key), listen=[remote], upstream=address(upstream), deduplicate=False)),
                    ('client', dict(key_file=str(key), listen=entry, groups=[dict(name='machine-a', entries=[relay.address])], relay_key_file=str(authenticated.key), max_lanes_per_entry=2, deduplicate=False)),
                ]:
                    path = root / f'{role}.json'
                    path.write_text(json.dumps(config))
                    log = open(root / f'{role}.log', 'w+')
                    logs.append(log)
                    processes.append(subprocess.Popen([str(BINARY), role, str(path)], stdout=log, stderr=log,
                                                      env=dict(os.environ, XRELAY_HEALTH_FILE=str(root / (role+'-health.json')))))
                unknown = udp()
                unknown.sendto(b'unbound', ('127.0.0.1', int(remote.rsplit(':', 1)[1])))
                time.sleep(0.2)
                self.assertFalse(received, 'unbound data reached upstream')
                unknown.close()
                apps = [udp(), udp()]
                for app in apps:
                    self.addCleanup(app.close)
                for index, app in enumerate(apps):
                    # Each new application must have a prepared session before its first packet.
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        events = []
                        for line in (root / 'client.log').read_text().splitlines():
                            try:
                                events.append(json.loads(line))
                            except json.JSONDecodeError:
                                pass
                        prepared = {tuple(e['session']) for e in events if e.get('event') == 'selected'}
                        if len(prepared) >= index + 1:
                            break
                        time.sleep(0.01)
                    self.assertGreaterEqual(len(prepared), index + 1, 'no replacement warm session before reconnect')
                    payload = bytes([index]) + os.urandom(1199)
                    app.sendto(payload, ('127.0.0.1', int(entry.rsplit(':', 1)[1])))
                    deadline = time.monotonic() + 6
                    response = None
                    while time.monotonic() < deadline:
                        try:
                            response, _ = app.recvfrom(65535)
                            break
                        except socket.timeout:
                            if any(p.poll() is not None for p in processes):
                                break
                    self.assertEqual(response, payload, 'authenticated end-to-end UDP did not return')
                    claimed = [json.loads(line)['session'] for line in (root / 'client.log').read_text().splitlines()
                               if '"event":"claim"' in line]
                    self.assertIn(tuple(claimed[-1]), prepared, 'reconnect did not claim a prepared session')
                peers = [{p for data, p in received if data[0] == i} for i in range(2)]
                self.assertEqual([len(p) for p in peers], [1, 1])
                self.assertNotEqual(peers[0], peers[1], 'application sessions share upstream socket')
                deadline = time.monotonic() + 7
                while not all((root / (role+'-health.json')).exists() for role in ['client','server']):
                    self.assertLess(time.monotonic(), deadline, 'service health snapshot missing')
                    time.sleep(.02)
                for role in ['client','server']:
                    health = json.loads((root / (role+'-health.json')).read_text())
                    self.assertEqual(health['role'], role)
                    self.assertIn('duplicates', health['counters'])
                    self.assertTrue(any(s['selected_groups'] and s['effective_mtu'] >= 1232 for s in health['sessions']))
                    self.assertFalse(any(name in json.dumps(health) for name in ['token','key_file','secret']))
                for app in apps:
                    app.close()
            finally:
                for p in processes:
                    if p.poll() is None:
                        p.terminate()
                    p.wait(timeout=3)
                relay.close()
                authenticated.close()
                stop.set()
                worker.join()
                upstream.close()
                for log in logs:
                    log.seek(0)
                    print(log.read())
                    log.close()


if __name__ == '__main__':
    unittest.main()
