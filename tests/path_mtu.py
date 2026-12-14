#!/usr/bin/env python3
"""Synthetic MTU acceptance through authenticated XDP relay namespaces."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(sys.argv[1])
CLIENT, RELAY, LANDING = sys.argv[2:]
processes, files, results, phases = [], [], [], []


def spawn(ns, name, *args, env=None):
    log = (ROOT / (name + '.log')).open('w')
    files.append(log)
    p = subprocess.Popen(['ip', 'netns', 'exec', ns, *map(str, args)], stdout=log, stderr=log, env=env)
    processes.append(p)
    return p


def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=3)
    processes.remove(p)


def events(name):
    values = []
    for line in (ROOT / (name + '.log')).read_text().splitlines():
        try:
            values.append(json.loads(line))
        except ValueError:
            pass
    return values


def wait(check, timeout=45):
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, 'condition timed out'
        time.sleep(.1)


def mtu(size):
    phases.append(dict(mtu=size,unix_time=time.time()))
    (ROOT/'phases.json').write_text(json.dumps(phases,indent=2))
    for ns, dev in [(CLIENT, 'cr'), (RELAY, 'rc'), (RELAY, 'rs'), (LANDING, 'sr')]:
        subprocess.check_call(['ip', '-n', ns, 'link', 'set', dev, 'mtu', str(size)])


def qualified(name, ceiling, since=0, session=None):
    log = events(name)
    selected = {tuple(e['session']): e['lanes'] for e in log if e.get('event') == 'selected'}
    return any(e.get('event') == 'probe' and (session is None or e['session'] == session)
               and e['lane'] in selected.get(tuple(e['session']), ()) and e['verified'] == ceiling
               for e in log[since:])


def config(name, value):
    path = ROOT / (name + '.json')
    path.write_text(json.dumps(value))
    return path


try:
    for key in ['key', 'relay-key']:
        (ROOT / key).write_bytes(os.urandom(32))
    for ns, dev in [(CLIENT, 'cr'), (RELAY, 'rc'), (RELAY, 'rs'), (LANDING, 'sr')]:
        spawn(ns, 'capture-' + ns + '-' + dev, 'tcpdump', '-U', '-n', '-i', dev, '-w', ROOT / (ns + '-' + dev + '.pcap'))
    relay_config = dict(key_file=str(ROOT/'relay-key'),
                        interfaces=['rc','rs'], quota_command=['true'],
                        endpoints=[dict(listen='192.0.2.1:443',upstream='10.242.0.2:443'),
                                   dict(listen='[fd42:248::1]:443',upstream='[fd42:242::2]:443')])
    spawn(RELAY, 'relay', ROOT/'xrelay', 'relay', config('relay', relay_config))
    wait(lambda: any(e.get('event') == 'relay_dns' for e in events('relay')), 10)
    server_config = dict(key_file=str(ROOT/'key'), listen=['0.0.0.0:443','[::]:443'],
                         upstream='127.0.0.1:24445', budget=1452, deduplicate=False)
    spawn(LANDING, 'landing', ROOT/'xrelay', 'server', config('landing', server_config))
    # These links simulate access MTUs. They do not simulate a PPPoE protocol session.
    mtu(1492)
    (ROOT/'pump.py').write_text('''import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(.2)
while True:
 s.sendto(b'pump',('127.0.0.1',24440))
 try:s.recv(65535)
 except socket.timeout:pass
 time.sleep(.1)
''')
    (ROOT/'echo.py').write_text('''import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('127.0.0.1',24445))
while True:
 d,a=s.recvfrom(65535);s.sendto(d,a)
''')
    (ROOT/'datagrams.py').write_text('''import json,socket,sys,time
from pathlib import Path
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(.5)
root=Path(sys.argv[2]) if len(sys.argv)>2 else None
phases=[('initial',1444),('lowered',1232),('restored',1444)] if root else [('static',int(sys.argv[1]))]
for phase,limit in phases:
 if root:
  while (root/'udp-phase').read_text()!=phase:
   s.sendto(b'udp-live-warm',('127.0.0.1',24440))
   try:s.recv(65535)
   except socket.timeout:pass
   time.sleep(.1)
 deadline=time.monotonic()+45
 probe=bytes([99])*limit
 while True:
  s.sendto(probe,('127.0.0.1',24440))
  try:
   if s.recv(65535)==probe:break
  except socket.timeout:pass
  assert time.monotonic()<deadline,'application session did not qualify its ceiling'
 s.setblocking(False)
 try:
  while True:s.recv(65535)
 except BlockingIOError:pass
 s.settimeout(.5);rows=[]
 for size in [0,1200,1232,1233,1400,1444,1445,1452]:
  d=bytes((i*31+size)%256 for i in range(size));s.sendto(d,('127.0.0.1',24440))
  try:r=s.recv(65535);assert r==d;ok=True
  except socket.timeout:ok=False
  assert ok==(size<=limit),(phase,size,limit,ok)
  rows.append(dict(size=size,echo=ok))
 print(json.dumps(dict(phase=phase,datagrams=rows) if root else rows),flush=True)
 if root:(root/('udp-'+phase+'.json')).write_text(json.dumps(rows))
''')
    def start_client(name, address):
        cfg = dict(key_file=str(ROOT/'key'),relay_key_file=str(ROOT/'relay-key'),
                   listen='127.0.0.1:24440',groups=[dict(name='relay-a', entries=[address])],
                   max_lanes_per_entry=1,max_active_groups=1,budget=1452,deduplicate=False)
        p = spawn(CLIENT, name, ROOT/'xrelay', 'client', config(name, cfg))
        pump = spawn(CLIENT, name+'-pump', 'python3', ROOT/'pump.py')
        return p, pump
    def datagrams(phase, ceiling):
        out = subprocess.check_output(['ip','netns','exec',CLIENT,'python3',str(ROOT/'datagrams.py'),str(ceiling)],text=True)
        rows=json.loads(out)
        results.append(dict(case=phase,datagrams=rows))
        print(json.dumps(results[-1]),flush=True)
    echo = spawn(LANDING, 'echo', 'python3', ROOT/'echo.py')
    for family, address, ceiling in [(4,'192.0.2.1:443',1452),(6,'[fd42:248::1]:443',1444)]:
        name='client-v'+str(family)
        p,pump=start_client(name,address)
        wait(lambda: qualified(name,ceiling))
        datagrams('mtu1492-v'+str(family),ceiling)
        if family == 6:
            (ROOT/'udp-phase').write_text('initial')
            raw=spawn(CLIENT,'udp-live','python3',ROOT/'datagrams.py','1444',ROOT)
            wait(lambda: (ROOT/'udp-initial.json').exists(),60)
            sid=[e['session'] for e in events(name) if e.get('event') == 'claim'][-1]
            for phase,link_mtu,limit in [('lowered',1280,1232),('restored',1492,1444)]:
                mark=len(events(name));mtu(link_mtu)
                wait(lambda: qualified(name,limit,mark,sid),60)
                (ROOT/'udp-phase').write_text(phase)
                wait(lambda: (ROOT/('udp-'+phase+'.json')).exists(),15)
                results.append(dict(case='udp-live-'+phase,mtu=link_mtu,
                                    datagrams=json.loads((ROOT/('udp-'+phase+'.json')).read_text())))
                print(json.dumps(results[-1]),flush=True)
            stop(raw)
        stop(pump);stop(p)
    stop(echo)
    qs=spawn(LANDING,'quic-1492-server',ROOT/'quic-probe','server','127.0.0.1:24445')
    time.sleep(.3)
    for family,address in [(4,'192.0.2.1:443'),(6,'[fd42:248::1]:443')]:
        name='quic1492-v'+str(family)
        p,pump=start_client(name,address)
        wait(lambda: qualified(name,1452 if family==4 else 1444))
        q=spawn(CLIENT,name+'-probe',ROOT/'quic-probe','client','127.0.0.1:24440','1048576')
        q.wait(timeout=45)
        assert q.returncode==0, 'MTU1492 QUIC transfer failed'
        results.append(dict(case=name,initial_packet_size=1280,**json.loads((ROOT/(name+'-probe.log')).read_text().splitlines()[-1])))
        print(json.dumps(results[-1]),flush=True)
        stop(q);stop(pump);stop(p)
    stop(qs)
    # Keep a real QUIC transfer active while the external path decreases and recovers.
    # This helper normally starts at 1280. IPv6 MTU1280 only carries 1232 UDP bytes.
    mtu(1280)
    p,pump=start_client('client-minimum','[fd42:248::1]:443')
    wait(lambda: qualified('client-minimum',1232))
    qs=spawn(LANDING,'quic-default-server',ROOT/'quic-probe','server','127.0.0.1:24445')
    time.sleep(.3)
    q=spawn(CLIENT,'quic-default-client',ROOT/'quic-probe','client','127.0.0.1:24440','1048576')
    time.sleep(7)
    assert q.poll() is None or q.returncode != 0, 'default 1280 Initial unexpectedly passed a 1232 UDP ceiling'
    stop(q);stop(qs);stop(pump);stop(p)
    results.append(dict(case='ipv6-mtu1280-default-quic',initial_packet_size=1280,result='no transfer within 7 seconds'))
    print(json.dumps(results[-1]),flush=True)
    env=dict(os.environ, XRELAY_TEST_PACKET_SIZE='1200')
    qs=spawn(LANDING,'quic-1200-server',ROOT/'quic-probe','server','127.0.0.1:24445',env=env)
    p,pump=start_client('client-quic','[fd42:248::1]:443')
    wait(lambda: qualified('client-quic',1232))
    time.sleep(.3)
    q=spawn(CLIENT,'quic-1200-minimum',ROOT/'quic-probe','client','127.0.0.1:24440','1048576',env=env)
    q.wait(timeout=15)
    assert q.returncode==0, 'explicit 1200 Initial QUIC transfer failed'
    stop(q)
    results.append(dict(case='ipv6-mtu1280-quic',initial_packet_size=1200,disable_path_mtu_discovery=True,**json.loads((ROOT/'quic-1200-minimum.log').read_text().splitlines()[-1])))
    print(json.dumps(results[-1]),flush=True)
    mtu(1492)
    mark=len(events('client-quic'))
    wait(lambda: qualified('client-quic',1444,mark),60)
    # Limit only owned veth queues so the transfer spans the live MTU changes.
    for ns,dev in [(CLIENT,'cr'),(LANDING,'sr')]:
        subprocess.check_call(['ip','netns','exec',ns,'tc','qdisc','add','dev',dev,'root','netem','delay','10ms','rate','8mbit'])
    q=spawn(CLIENT,'quic-live',ROOT/'quic-probe','client','127.0.0.1:24440','16777216',env=dict(env,XRELAY_TEST_PROGRESS='1'))
    time.sleep(1)
    assert q.poll() is None
    live_session=[e['session'] for e in events('client-quic') if e.get('event') == 'claim'][-1]
    wait(lambda: any(e.get('event') == 'probe' and e.get('session') == live_session
                     and e['verified'] > 1232 for e in events('client-quic')),20)
    mark=len(events('client-quic'));mtu(1280)
    wait(lambda: qualified('client-quic',1232,mark,live_session),15)
    def stats():
        return [e['counters'] for e in events('client-quic') if e.get('event') == 'stats']
    # Anchor to a fresh low-MTU counter sample, then require another sample with real data progress.
    count=len(stats())
    wait(lambda: len(stats()) > count,10)
    def verified():
        progress=[e['verified_bytes'] for e in events('quic-live') if 'verified_bytes' in e]
        return progress[-1] if progress else 0
    before=stats()[-1]['bytes_in'];before_verified=verified();low_begin=time.time()
    wait(lambda: verified() >= before_verified + 131072,15)
    low_verified=verified()-before_verified
    low_progress=stats()[-1]['bytes_in']-before
    low_end=time.time()
    print(json.dumps(dict(case='live-low-mtu-progress',mtu=1280,udp_payload_bytes=low_progress,
                          verified_stream_bytes=low_verified,unix_begin=low_begin,unix_end=low_end)),flush=True)
    mark=len(events('client-quic'));mtu(1492)
    wait(lambda: qualified('client-quic',1444,mark),60)
    q.wait(timeout=60)
    assert q.returncode==0, 'live MTU transfer failed'
    result=json.loads((ROOT/'quic-live.log').read_text().splitlines()[-1])
    assert result['bytes']==16777216
    results.append(dict(case='ipv6-live-1492-1280-1492-quic',initial_packet_size=1200,disable_path_mtu_discovery=True,low_mtu_udp_payload_bytes=low_progress,low_mtu_verified_stream_bytes=low_verified,low_mtu_counter_begin=low_begin,low_mtu_counter_end=low_end,**result))
    print(json.dumps(results[-1]),flush=True)
    stop(q);stop(qs);stop(pump);stop(p)
    (ROOT/'results.json').write_text(json.dumps(results,indent=2))
    print('PASS path MTU adaptation',flush=True)
finally:
    for p in list(reversed(processes)):
        stop(p)
    for f in files:
        f.close()
    # An IPv4 fragment or IPv6 fragment header fails acceptance.
    for capture in ROOT.glob('*.pcap'):
        out=subprocess.check_output(['tcpdump','-n','-r',str(capture),'ip[6:2] & 0x3fff != 0 or ip6 protochain 44'],stderr=subprocess.DEVNULL,text=True)
        assert not out,(capture,out)
    print('PASS no IPv4 or IPv6 fragments in captures',flush=True)
