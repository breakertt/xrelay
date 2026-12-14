#!/usr/bin/env python3
"""Seeded UDP impairment checks. All generated traffic is synthetic."""
import argparse
import heapq
import json
import os
from pathlib import Path
import random
import selectors
import socket
import struct
import subprocess
import threading
import time
from relay_fixture import AuthenticatedRelay


def endpoint(value):
    if value.startswith('['):
        host, port = value[1:].split(']:')
        if '%' in host:
            host, scope = host.split('%')
            return socket.AF_INET6, (host, int(port), 0, int(scope))
        return socket.AF_INET6, (host, int(port))
    host, port = value.rsplit(':', 1)
    return socket.AF_INET, (host, int(port))


def bound():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    s.setblocking(False)
    return s


class Relay:
    """Each local source receives its own upstream NAT mapping."""
    def __init__(self, remote, seed, delay=0, loss=0, fixture=False):
        self.auth = AuthenticatedRelay(remote) if fixture else None
        self.family, self.remote = endpoint(self.auth.address if self.auth else remote)
        self.front = socket.socket(self.family, socket.SOCK_DGRAM)
        self.front.bind(('127.0.0.1' if self.family == socket.AF_INET else '::1', 0))
        self.front.setblocking(False)
        self.address = ('127.0.0.1:%d' if self.family == socket.AF_INET else '[::1]:%d') % self.front.getsockname()[1]
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.front, selectors.EVENT_READ, None)
        self.mapping = {}
        self.delay, self.loss, self.cap = delay, loss, 65535
        self.random = random.Random(seed)
        self.queue = []
        self.serial = 0
        self.stop = threading.Event()
        self.rotate = threading.Event()
        self.forwarded = self.dropped = self.bytes = 0
        self.business = {"up": [], "down": []}
        self.duplicate = False
        self.drop_business = None
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            if self.rotate.is_set():
                for s in self.mapping.values():
                    self.selector.unregister(s)
                    s.close()
                self.mapping.clear()
                self.rotate.clear()
            for key, _ in self.selector.select(0.002):
                s, app = key.fileobj, key.data
                try:
                    if app is None:
                        data, peer = s.recvfrom(65535)
                        if peer not in self.mapping:
                            out = socket.socket(self.family, socket.SOCK_DGRAM)
                            out.connect(self.remote)
                            out.setblocking(False)
                            self.mapping[peer] = out
                            self.selector.register(out, selectors.EVENT_READ, peer)
                        target, destination = self.mapping[peer], None
                    else:
                        data = s.recv(65535)
                        target, destination = self.front, app
                except (BlockingIOError, ConnectionRefusedError, OSError):
                    continue
                if data.startswith(b'g:'):
                    direction = 'up' if app is None else 'down'
                    self.business[direction].append(data)
                    if self.drop_business == direction:
                        self.dropped += 1
                        continue
                if len(data) > self.cap or self.random.random() < self.loss:
                    self.dropped += 1
                    continue
                self.serial += 1
                heapq.heappush(self.queue, (time.monotonic() + self.delay, self.serial, target, destination, data))
            while self.queue and self.queue[0][0] <= time.monotonic():
                _, _, target, destination, data = heapq.heappop(self.queue)
                try:
                    if destination is None:
                        target.send(data)
                    else:
                        target.sendto(data, destination)
                    if self.duplicate and data.startswith(b'g:'):
                        if destination is None: target.send(data)
                        else: target.sendto(data, destination)
                    self.forwarded += 1
                    self.bytes += len(data)
                except OSError:
                    self.dropped += 1
        for s in list(self.mapping.values()) + [self.front]:
            s.close()
        self.selector.close()

    def close(self):
        self.stop.set()
        self.thread.join()
        if self.auth:
            self.auth.close()


class Client:
    def __init__(self, args, name, entries, k=1, pool=1, deduplicate=False, group_entries=None):
        port = bound()
        self.address = port.getsockname()
        port.close()
        groups = [dict(name=f'machine-{i}', entries=members)
                  for i, members in enumerate(group_entries or [[entry] for entry in entries])]
        config = dict(key_file=str(Path(args.key).resolve()), listen='%s:%d' % self.address,
                      groups=groups, relay_key_file=str(Path(args.output) / 'relay-key'), max_active_groups=min(k, len(groups)), max_lanes_per_entry=pool, deduplicate=deduplicate)
        Path(args.output, 'relay-key').write_bytes(Path(args.relay_key).read_bytes())
        path = Path(args.output) / (name + '.json')
        path.write_text(json.dumps(config))
        self.log_path = Path(args.output) / (name + '.log')
        self.log = self.log_path.open('w')
        self.process = subprocess.Popen([args.binary, 'client', str(path)], stdout=self.log, stderr=self.log)
        self.app = bound()
        self.tag = os.urandom(8)
        self.number = 0

    def traffic(self, count, spacing=0.005, size=256, settle=0.5):
        sent, returned, delays = {}, set(), []
        duplicates = 0
        deadline = time.monotonic()
        for i in range(count):
            while time.monotonic() < deadline:
                duplicates += self.drain(sent, returned, delays)
                time.sleep(0.001)
            self.number += 1
            data = self.tag + struct.pack('!I', self.number) + bytes(size - 12)
            sent[self.number] = time.monotonic()
            self.app.sendto(data, self.address)
            deadline += spacing
            duplicates += self.drain(sent, returned, delays)
        end = time.monotonic() + settle
        while time.monotonic() < end:
            duplicates += self.drain(sent, returned, delays)
            time.sleep(0.001)
        delays.sort()
        return dict(sent=count, returned=len(returned), loss=(count-len(returned))/count,
                    duplicates=duplicates, p50_ms=delays[len(delays)//2] if delays else None,
                    p95_ms=delays[min(len(delays)-1,int(len(delays)*.95))] if delays else None)

    def drain(self, sent, returned, delays):
        duplicates = 0
        while True:
            try:
                data = self.app.recv(65535)
            except BlockingIOError:
                return duplicates
            if data[:8] != self.tag or len(data) < 12:
                continue
            number, = struct.unpack('!I', data[8:12])
            if number not in sent:
                continue
            assert data[12:] == bytes(len(data)-12), 'payload changed'
            if number in returned:
                duplicates += 1
            else:
                returned.add(number)
                delays.append((time.monotonic()-sent[number])*1000)

    def events(self):
        events = []
        for line in self.log_path.read_text().splitlines():
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        return events

    def session_events(self):
        events = self.events()
        claims = [e for e in events if e.get('event') == 'claim']
        if not claims:
            return events
        session = claims[0]['session']
        return [e for e in events if 'session' not in e or e['session'] == session]

    def close(self):
        self.process.terminate()
        self.process.wait(timeout=5)
        self.log.close()
        self.app.close()


def echo(args):
    family, addr = endpoint(args.listen)
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.bind(addr)
    count = 0
    peers = set()
    while True:
        data, peer = s.recvfrom(65535)
        s.sendto(data, peer)
        count += 1
        peers.add(peer)
        if count % 1000 == 0:
            print(json.dumps(dict(event='echo', packets=count, peers=len(peers))), flush=True)


def run(args):
    Path(args.output).mkdir(parents=True, exist_ok=True)
    results = []
    def record(name, result):
        value = dict(case=name, **result)
        results.append(value)
        print(json.dumps(value), flush=True)
        (Path(args.output)/'results.json').write_text(json.dumps(results, indent=2))

    for k in [1, 2]:
        relays = [Relay(args.server, 100, .005), Relay(args.server, 200, .005)]
        c = Client(args, f'groups-{k}', [r.address for r in relays], k=k)
        try:
            c.traffic(240, .025, settle=1)
            events=c.session_events()
            qualified={e['lane'] for e in events if e.get('event')=='probe'}
            assert len(qualified)==2, 'comparison requires two qualified lanes'
            selections=[e['lanes'] for e in events if e.get('event')=='selected']
            expected=k
            assert selections and len(selections[-1])==expected, 'comparison selection is not ready'
            for relay in relays:
                relay.loss=.1
                relay.bytes=0
            result = c.traffic(800, .003, settle=1)
            record(f'groups-{k}', dict(**result, seed=[100,200], one_way_delay_ms=[5,5], drop_probability=.1,
                                    relay_bytes=sum(r.bytes for r in relays)))
            assert result['returned'] > 300, 'forwarding stalled'
        finally:
            c.close()
            for r in relays:
                r.close()

    relay = Relay(args.server, 300)
    c = Client(args, 'rebind', [relay.address])
    try:
        c.traffic(50, .02, settle=1)
        before = [e for e in c.session_events() if e.get('event')=='mapping']
        relay.rotate.set()
        result = c.traffic(400, .02, settle=1)
        after = [e for e in c.session_events() if e.get('event')=='mapping']
        record('nat-rebind', dict(**result, mappings=len(after), reset_observed=after[-1].get('old') is not None))
        assert len(after)>len(before) and after[-1]['new']!=before[-1]['new']
        assert result['returned']>200
    finally:
        c.close(); relay.close()

    relays = [Relay(args.server,400), Relay(args.server,500,.01)]
    c = Client(args, 'mtu-change', [r.address for r in relays], k=1)
    try:
        c.traffic(100,.02,settle=1)
        relays[0].cap=1300
        c.traffic(250,.02,settle=1)
        result=c.traffic(100,.01,size=1400,settle=1)
        events=c.session_events()
        ids={e['lane']:e['entry'] for e in events if e.get('event')=='lane'}
        chosen=[ids[i] for e in events if e.get('event')=='selected' for i in e['lanes']][-1:]
        record('mtu-change',dict(**result, final_entries=chosen, injected_payload_cap=1300))
        assert result['returned']>90 and chosen==[1]
    finally:
        c.close()
        for r in relays:r.close()

    # Persistent high RTT must complete registration and selection.
    relay=Relay(args.server,600,.2)
    c=Client(args,'high-rtt',[relay.address])
    try:
        result=c.traffic(60,.04,settle=4)
        record('high-rtt',dict(**result,injected_rtt_ms=400))
        assert result['returned']>40
    finally:
        c.close();relay.close()

    if args.server6:
        c=Client(args,'dual-stack',[args.server,args.server6],group_entries=[[args.server,args.server6]])
        try:
            c.traffic(50,.02,settle=1)
            result=c.traffic(100,.01,size=1400,settle=1)
            maps=[e['new'] for e in c.session_events() if e.get('event')=='mapping']
            record('dual-stack',dict(**result,observed=maps))
            assert len(maps)==2 and result['returned']==100 and result['duplicates']==0
        finally:c.close()

    c=Client(args,'pool',[args.server],k=1,pool=3)
    try:
        # Qualification alternates three baseline samples with size probes.
        deadline=time.monotonic()+15
        while True:
            probes=[e for e in c.events() if e.get('event')=='probe']
            if sum(e['size']==1232 for e in probes)>=3:
                break
            assert time.monotonic()<deadline, 'warm lane did not qualify'
            time.sleep(.03)
        time.sleep(21)
        idle_probes=sum(e.get('event')=='probe' for e in c.events())-len(probes)
        assert 1<=idle_probes<=3, 'warm idle probing is too frequent'
        c.traffic(1050,.03,settle=1)
        ports=[e['local'] for e in c.events() if e.get('event')=='lane']
        record('source-ports',dict(sockets=len(ports),unique_ports=len(set(ports)),warm_idle_probes_21s=idle_probes))
        assert len(ports)==len(set(ports))==4, 'expected three stable active ports and one warm spare'
        time.sleep(66)
        stats=[e for e in c.events() if e.get('event')=='stats']
        assert stats[-1]['lanes']==2 and stats[-1]['sessions']==2, 'idle pool must retain one application lane and one warm spare'
        result=c.traffic(1,.01,settle=.3)
        record('idle-resume',dict(**result,idle_lanes=stats[-1]['lanes']))
        assert result['returned']==1
    finally:c.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    sub=parser.add_subparsers(dest='command',required=True)
    e=sub.add_parser('echo');e.add_argument('--listen',default='127.0.0.1:24445')
    r=sub.add_parser('run')
    r.add_argument('--binary',required=True);r.add_argument('--key',required=True)
    r.add_argument('--relay-key',required=True);r.add_argument('--server',required=True);r.add_argument('--server6')
    r.add_argument('--output',required=True)
    args=parser.parse_args()
    (echo if args.command=='echo' else run)(args)
