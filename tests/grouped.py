#!/usr/bin/env python3
"""Real process/socket checks. Delay, loss, and UDP workloads are synthetic."""
import json
from collections import Counter
import hashlib
import shutil
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from integration import BINARY, udp, address
from scenarios import Relay
from relay_fixture import KEY


class Grouped(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='xrelay-grouped-')
        self.root = Path(self.temp.name)
        self.key = self.root / 'key'
        self.key.write_bytes(os.urandom(32))
        self.processes, self.logs, self.relays, self.sockets = [], [], [], []
        self.upstream = udp()
        self.received = []
        self.packet_checks, self.timeline = [], []
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.echo)
        self.worker.start()

    def tearDown(self):
        try:
            for process in self.processes:
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=3)
            self.stop.set()
            self.worker.join(timeout=3)
            for relay in self.relays:
                relay.close()
            for sock in self.sockets + [self.upstream]:
                sock.close()
            for log in self.logs:
                log.close()
        finally:
            result = self._outcome.result
            if sys.exc_info()[0] is not None or any(test is self for test, _ in result.failures + result.errors):
                self.preserve('failure')
            self.temp.cleanup()

    def preserve(self, reason):
        parent = Path(os.environ.get('XRELAY_TEST_OUTPUT', '/var/tmp/xrelay-grouped-evidence'))
        parent.mkdir(parents=True, exist_ok=True)
        destination = Path(tempfile.mkdtemp(prefix=self._testMethodName+'-'+reason+'-', dir=parent))
        for path in self.root.glob('*.log'):
            shutil.copyfile(path, destination/path.name)
        fixtures = [dict(address=r.address, delay=r.delay, loss=r.loss, cap=r.cap,
                         forwarded=r.forwarded, dropped=r.dropped,
                         business={direction:[packet.hex() for packet in packets]
                                   for direction,packets in r.business.items()}) for r in self.relays]
        (destination/'fixture.json').write_text(json.dumps(fixtures, indent=2))
        (destination/'packets.json').write_text(json.dumps(self.packet_checks, indent=2))
        (destination/'timeline.json').write_text(json.dumps(self.timeline, indent=2))
        (destination/'schedule.json').write_text(json.dumps([e for e in self.events() if e.get('event')=='selected'] if (self.root/'client.log').exists() else [], indent=2))
        (destination/'upstream.json').write_text(json.dumps([
            dict(payload=data.hex(), peer=peer) for data,peer in self.received], indent=2))
        print('Grouped evidence: '+str(destination), flush=True)
        return destination

    def assert_packets(self, actual, expected, copies=1, label='exchange'):
        wanted, observed = Counter(expected), Counter(actual)
        wanted = Counter({packet:count*copies for packet,count in wanted.items()})
        def describe(counts):
            return [dict(packet_id=hashlib.sha256(packet).hexdigest(), prefix=packet[:16].hex(), count=count)
                    for packet,count in counts.items()]
        check = dict(label=label, at=time.monotonic(), selected=self.selected(),
                     expected=describe(wanted), actual=describe(observed),
                     missing=describe(wanted-observed), extra=describe(observed-wanted))
        self.packet_checks.append(check)
        self.assertEqual(observed, wanted, json.dumps(dict(label=label, missing=check['missing'], extra=check['extra'])))

    def echo(self):
        while not self.stop.is_set():
            try:
                data, peer = self.upstream.recvfrom(65535)
                self.received.append((data, peer))
                self.upstream.sendto(data, peer)
            except socket.timeout:
                pass

    def spawn(self, role, config):
        path = self.root / f'{role}.json'
        path.write_text(json.dumps(dict(key_file=str(self.key), **config)))
        log = (self.root / f'{role}.log').open('w')
        self.logs.append(log)
        process = subprocess.Popen([str(BINARY), role, str(path)], stdout=log, stderr=log)
        self.processes.append(process)

    def start(self, deduplicate=False, same_machine=False, dual=False, lanes_per_entry=2, prefer_full_mtu=False):
        listener = udp()
        remote = address(listener)
        listener.close()
        listeners = [remote]
        if dual:
            v6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            v6.bind(('::1', 0))
            listeners.append(f'[::1]:{v6.getsockname()[1]}')
            v6.close()
        self.spawn('server', dict(listen=listeners, upstream=address(self.upstream), deduplicate=deduplicate))
        self.relays = [Relay(target, 900+i, delay=0.005, fixture=True) for i, target in enumerate(listeners if dual else [remote, remote])]
        entries = [r.address for r in self.relays]
        groups = ([dict(name='machine-a', entries=entries)] if same_machine else
                  [dict(name=f'machine-{i}', entries=[entry]) for i, entry in enumerate(entries)])
        local = udp()
        self.local = local.getsockname()
        local.close()
        (self.root / 'relay-key').write_bytes(KEY)
        self.spawn('client', dict(listen='%s:%d' % self.local, groups=groups, relay_key_file=str(self.root / 'relay-key'),
                                  max_lanes_per_entry=lanes_per_entry, deduplicate=deduplicate, prefer_full_mtu=prefer_full_mtu))
        self.wait(lambda: any(e.get("event") == "start" for e in self.events()), 3)
        self.app = udp()
        self.sockets.append(self.app)
        self.app.sendto(b'g:warm', self.local)
        self.wait(lambda: bool(self.received), 5)
        self.wait_selection(1 if same_machine else 2)
        time.sleep(1.1)
        self.drain(self.app)

    def events(self):
        events = []
        for line in (self.root / 'client.log').read_text().splitlines():
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        return events

    def selected(self):
        events = self.events()
        claims = [e for e in events if e.get('event') == 'claim' and e['app'] == address(self.app)]
        if not claims:
            return None
        selected = [e for e in events if e.get('event') == 'selected' and e['session'] == claims[-1]['session']]
        return selected[-1] if selected else None

    def wait_selection(self, count):
        self.wait(lambda: self.selected() is not None and len(self.selected()['groups']) == count, 12)

    def ceilings(self):
        selected = self.selected()
        verified = {e['lane']: e['verified'] for e in self.events()
                    if e.get('event') == 'probe' and e['session'] == selected['session']}
        return {group: verified[lane] for group, lane in selected['groups']}

    def wait(self, condition, seconds):
        deadline = time.monotonic() + seconds
        while not condition():
            for process in self.processes:
                self.assertIsNone(process.poll(), (self.root / 'client.log').read_text())
            self.assertLess(time.monotonic(), deadline, (self.root / 'client.log').read_text())
            time.sleep(0.02)

    @staticmethod
    def drain(sock):
        result = []
        while True:
            try:
                result.append(sock.recvfrom(65535)[0])
            except socket.timeout:
                return result

    def exchange(self, count, tag):
        packets = [b'g:' + tag + i.to_bytes(4, 'big') + bytes(200) for i in range(count)]
        for packet in packets:
            self.app.sendto(packet, self.local)
            time.sleep(0.003)
        returned = []
        self.wait(lambda: len([d for d, _ in self.received if d in packets]) >= count, 5)
        deadline = time.monotonic() + 5
        while len(returned) < count and time.monotonic() < deadline:
            returned.extend(self.drain(self.app))
        self.assert_packets(returned, packets)
        return packets

    def test_adaptive_two_groups_rotate_both_directions_and_fail_over(self):
        self.start()
        before = [[len(r.business[d]) for d in ['up', 'down']] for r in self.relays]
        self.exchange(40, b'rr')
        after = [[len(r.business[d])-before[i][j] for j, d in enumerate(['up', 'down'])]
                 for i, r in enumerate(self.relays)]
        self.assertEqual(after, [[20, 20], [20, 20]])
        self.assertEqual(len(self.selected()['groups']), 2, 'extra random ports inflated N')
        self.relays[0].loss = 1.0
        self.wait_selection(1)
        self.assertEqual(self.selected()['groups'][0][0], 1)
        self.exchange(40, b'failover')
        print(json.dumps(dict(case='grouped-rr-failover', packets_per_group=after, recovered=40)))

    def test_ipv4_ipv6_one_machine_counts_once(self):
        self.start(same_machine=True, dual=True)
        self.exchange(20, b'dual')
        self.wait(lambda: any(e.get('event') == 'mapping' and e.get('new', '').startswith('[') for e in self.events()), 5)
        self.assertEqual(len(self.selected()['groups']), 1)

    def test_duplicate_suppression_is_per_session_in_both_directions(self):
        self.start(deduplicate=True)
        for relay in self.relays:
            relay.duplicate = True
        self.exchange(20, b'dedup')
        packet = b'g:identical-across-sessions'
        apps = [self.app, udp()]
        self.sockets.append(apps[1])
        for app in apps:
            app.sendto(packet, self.local)
            app.sendto(packet, self.local)
        self.wait(lambda: len([d for d, _ in self.received if d == packet]) == 2, 5)
        for app in apps:
            self.assert_packets(self.drain(app), [packet], label='per-session-dedup')
        peers = {peer for d, peer in self.received if d == packet}
        self.assertEqual(len(peers), 2)

    @unittest.skipUnless(os.environ.get('XRELAY_QUIC'), 'set XRELAY_QUIC to the quic-probe binary')
    def test_quic_stream_survives_group_failure(self):
        self.start(deduplicate=True)
        self.stop.set()
        self.worker.join(timeout=3)
        target = address(self.upstream)
        self.upstream.close()
        log = (self.root / 'quic-server.log').open('w')
        self.logs.append(log)
        server = subprocess.Popen([os.environ['XRELAY_QUIC'], 'server', target], stdout=log, stderr=log)
        self.processes.append(server)
        self.wait(lambda: 'listening=' in (self.root / 'quic-server.log').read_text(), 5)
        probe = subprocess.Popen([os.environ['XRELAY_QUIC'], 'client', '%s:%d' % self.local, str(16*1024*1024)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.processes.append(probe)
        time.sleep(0.2)
        self.assertIsNone(probe.poll(), 'transfer ended before the injected failure')
        self.relays[0].loss = 1.0
        output, error = probe.communicate(timeout=65)
        self.assertEqual(probe.returncode, 0, error)
        result = json.loads(output)
        self.assertEqual(result['bytes'], 16*1024*1024)
        print(json.dumps(dict(case='quic-grouped-failover', **result)))

    def test_established_downlink_keeps_full_size_path_despite_higher_rtt(self):
        self.start(lanes_per_entry=1, prefer_full_mtu=True)
        self.relays[0].cap = 1232
        self.relays[1].delay = .065
        self.wait(lambda: self.ceilings() == {1: 1400}, 45)
        peer = self.received[-1][1]
        packets = [b'g:' + bytes([i]) * 1396 for i in range(10)]
        for packet in packets:
            self.upstream.sendto(packet, peer)
        self.app.settimeout(5)
        returned = [self.app.recv(2048) for _ in packets]
        self.assert_packets(returned, packets, label='established-downlink')

    def business_failure(self, direction):
        self.start(deduplicate=True, lanes_per_entry=1, prefer_full_mtu=True)
        self.relays[0].drop_business = direction
        sid = self.selected()['session']
        start = time.monotonic()
        for i in range(24):
            self.app.sendto(b'g:sample:' + bytes([i]), self.local)
            time.sleep(.005)
        def probes():
            return [e for e in self.events() if e.get('session') == sid and e.get('event') == 'probe']

        self.wait(lambda: any(e['data_loss'] >= .25 for e in probes()), 4)
        bad = next(e for e in probes() if e['data_loss'] >= .25)
        # The landing receives the downlink result in the next probe.
        if direction == 'down':
            def reported():
                events = probes()
                return any(e['lane'] == bad['lane'] for e in events[events.index(bad)+1:])
            self.wait(reported, 3)
        elapsed = time.monotonic() - start
        self.assertEqual(bad['loss'], 0)
        self.assertGreaterEqual(bad['delivery'][int(direction == 'down')][1], 2)
        self.drain(self.app)
        self.exchange(10, b'after')
        self.assertEqual(len(self.selected()['groups']), 2)
        def counts(d):
            return [sum(p.startswith(b'g:after') for p in r.business[d]) for r in self.relays]

        self.assertEqual(counts(direction), [0, 10])
        other = 'down' if direction == 'up' else 'up'
        self.assertEqual(sum(counts(other)), 10)
        print(json.dumps(dict(case='business-only-loss', direction=direction,
                              seconds=elapsed, recovered=10)))

    def test_business_only_uplink_failure(self):
        self.business_failure('up')

    def test_business_only_downlink_failure(self):
        self.business_failure('down')

    def test_repair_without_selection_or_duplicate_delivery(self):
        self.start(deduplicate=True, lanes_per_entry=1, prefer_full_mtu=True)
        before = self.selected()
        timings = {}
        for direction in ('up', 'down'):
            self.relays[0].drop_business = direction
            start = time.monotonic()
            packets = self.exchange(2, direction.encode())
            timings[direction] = round(time.monotonic() - start, 3)
            lost = [p for p in packets if p in self.relays[0].business[direction]]
            self.assertEqual(len(lost), 1)
            self.assertIn(lost[0], self.relays[1].business[direction])
            self.assertEqual(self.selected()['generation'], before['generation'])
            self.assertEqual(sum(p in packets for p, _ in self.received), 2)
        self.relays[0].drop_business = None
        clean = self.exchange(4, b'clean')
        for direction in ('up', 'down'):
            self.assertEqual(sum(p in clean for r in self.relays for p in r.business[direction]), 4)
        self.assertEqual(self.drain(self.app), [])
        # The cap admits the short payload but drops the encrypted receipts.
        packet = b'g:no-ack'
        for r in self.relays:
            r.cap = len(packet)
        self.app.sendto(packet, self.local)
        for direction in ('up', 'down'):
            self.wait(lambda: all(packet in r.business[direction] for r in self.relays), 1)
        self.assertEqual(self.drain(self.app), [packet])
        self.assertEqual(sum(p == packet for p, _ in self.received), 1)
        self.assertEqual(self.selected()['generation'], before['generation'])
        print(json.dumps(dict(case='isolated-loss', exchange_seconds=timings)))

    def test_size_aware_round_robin_preserves_both_directions(self):
        self.start(lanes_per_entry=1)
        self.relays[0].cap = 1232
        generation = self.selected()['generation']
        self.wait(lambda: self.ceilings() == {0: 1232, 1: 1400}, 15)
        time.sleep(1.1)
        for size, expected in [(200, [[20, 20], [20, 20]]), (1350, [[0, 0], [40, 40]])]:
            schedule = self.selected()
            self.timeline.append(dict(phase='stable-size-start', size=size, at=time.monotonic(), selected=schedule))
            before = [[len(r.business[d]) for d in ['up', 'down']] for r in self.relays]
            packets = [b'g:mtu:' + size.to_bytes(2, 'big') + i.to_bytes(4, 'big') + bytes(size - 12)
                       for i in range(40)]
            for packet in packets:
                self.app.sendto(packet, self.local)
                time.sleep(.003)
            returned = []
            deadline = time.monotonic() + 5
            while len(returned) < 40 and time.monotonic() < deadline:
                returned.extend(self.drain(self.app))
            self.assert_packets(returned, packets)
            after = [[len(r.business[d]) - before[i][j] for j, d in enumerate(['up', 'down'])]
                     for i, r in enumerate(self.relays)]
            self.assertEqual(after, expected)
            self.assertEqual(self.selected()['groups'], schedule['groups'])
            self.timeline.append(dict(phase='stable-size-end', size=size, at=time.monotonic(), selected=self.selected(), packets_per_group=after))
        self.relays[0].cap = 65535
        self.wait(lambda: self.ceilings() == {0: 1400, 1: 1400}, 40)
        self.assertEqual(self.selected()['generation'], generation)
        if os.environ.get('XRELAY_TEST_OUTPUT'):
            self.preserve('stable-size-aware')

    def test_healthy_primary_overlap_copies_expire_after_one_second(self):
        self.start(same_machine=True, lanes_per_entry=1)
        self.wait(lambda:len({e['lane'] for e in self.events() if e.get('event')=='probe' and e.get('session')==self.selected()['session']})==2, 8)
        initial = self.selected()
        primary = initial['groups'][0][1]
        lane_entries = {e['lane']:e['entry'] for e in self.events() if e.get('event')=='lane'}
        old_entry = lane_entries[primary]
        self.relays[old_entry].delay = .04
        self.timeline.append(dict(phase='healthy-primary-slowed', at=time.monotonic(), selected=initial, old_entry=old_entry))
        self.wait(lambda:self.selected()['groups'][0][1]!=primary, 25)
        switched = self.selected()
        acknowledged_at = time.monotonic()
        self.timeline.append(dict(phase='overlap-ack-observed', at=acknowledged_at, selected=switched))
        self.assertGreater(switched['generation'], initial['generation'])
        self.assertTrue(all(r.loss==0 and r.dropped==0 for r in self.relays))
        packet = b'g:healthy-overlap:' + bytes(180)
        self.app.sendto(packet, self.local)
        returned = self.drain(self.app)
        # Both directions copy within the one group: two uplinks produce four replies.
        self.assert_packets(returned, [packet], copies=4, label='legal-overlap-four-copies')
        self.assertEqual([[r.business[d].count(packet) for d in ['up','down']] for r in self.relays], [[1,2],[1,2]])
        self.assertEqual(sum(data==packet for data,_ in self.received), 2)
        self.timeline.append(dict(phase='overlap-data', at=time.monotonic(), selected=self.selected(), copies=len(returned)))
        self.assertLess(time.monotonic()-acknowledged_at, 1, 'overlap assertions missed the live window')
        time.sleep(max(0, acknowledged_at+1.1-time.monotonic()))
        late = b'g:after-overlap:' + bytes(180)
        self.app.sendto(late, self.local)
        returned = self.drain(self.app)
        self.assert_packets(returned, [late], label='expired-overlap-single-copy')
        expected = [[0,0],[0,0]]
        expected[1-old_entry] = [1,1]
        self.assertEqual([[r.business[d].count(late) for d in ['up','down']] for r in self.relays], expected)
        self.assertEqual(sum(data==late for data,_ in self.received), 1)
        self.assertEqual(self.selected()['generation'], switched['generation'])
        self.timeline.append(dict(phase='expired-overlap-data', at=time.monotonic(), selected=self.selected(), copies=len(returned)))
        if os.environ.get('XRELAY_TEST_OUTPUT'):
            self.preserve('healthy-handoff')
        print(json.dumps(dict(case='healthy-primary-overlap', overlap_copies=4, expired_copies=1)), flush=True)

    def test_generic_udp_escape_preserves_identical_datagrams(self):
        self.start()
        packet = b'g:generic-identical'
        self.app.sendto(packet, self.local)
        self.app.sendto(packet, self.local)
        self.wait(lambda: len([d for d, _ in self.received if d == packet]) == 2, 5)
        self.assert_packets(self.drain(self.app), [packet, packet], label='generic-identical')


if __name__ == '__main__':
    unittest.main()
