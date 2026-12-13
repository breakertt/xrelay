#!/usr/bin/env python3
"""Synthetic UDP lifecycle acceptance inside three owned private namespaces."""
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ROOT = Path(sys.argv[1])
CLIENT, RELAY, LANDING = sys.argv[2:5]
processes, files = [], []


def command(ns, *args):
    return subprocess.check_output(['ip', 'netns', 'exec', ns, *map(str, args)], text=True)


def spawn(ns, name, *args):
    log = (ROOT / (name + '.log')).open('w')
    files.append(log)
    process = subprocess.Popen(['ip', 'netns', 'exec', ns, *map(str, args)], stdout=log, stderr=log)
    processes.append(process)
    return process


def events(name):
    result = []
    for line in (ROOT / (name + '.log')).read_text().splitlines():
        try:
            result.append(json.loads(line))
        except ValueError:
            pass
    return result


def wait(check, timeout=75):
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline, 'condition timed out'
        assert all(p.poll() is None for p in processes), [(p.pid, p.poll()) for p in processes]
        time.sleep(.1)


def hosts(relay='1', landing='2'):
    (ROOT / 'hosts').write_text(f'127.0.0.1 localhost\n10.241.0.{relay} relay.example.net\nfd42:241::{relay} relay.example.net\n10.242.0.{landing} landing.example.net\nfd42:242::{landing} landing.example.net\n')


def address(ns, action, dev, v4, v6):
    subprocess.check_call(['ip', '-n', ns, 'addr', action, v4 + '/24', 'dev', dev])
    args = ['ip', '-n', ns, '-6', 'addr', action, v6 + '/64', 'dev', dev]
    subprocess.check_call(args + (['nodad'] if action == 'add' else []))


def maps(name):
    raw = command(RELAY, 'bpftool', '-j', 'map', 'dump', 'pinned', ROOT / 'bpf/relay/maps' / name)
    (ROOT / (name + '-snapshot.json')).write_text(raw)
    return json.loads(raw)


def key_bytes(entry):
    return bytes(int(v, 16) if isinstance(v, str) else v for v in entry['key'])


def phase(name):
    (ROOT / 'phase').write_text(name)
    print('PHASE', name, flush=True)


def echo_count(name):
    return sum(e.get('phase') == name for e in events('pump'))


def client_source_replace():
    """Replace one client's assigned source with one lane per literal entry."""
    for key in ['key', 'relay-key']:
        (ROOT / key).write_bytes(os.urandom(32))
    # This bridge preserves each client's source tuple across the private fixture.
    (ROOT / 'source-bridge.py').write_text('''import selectors,socket,sys
family=int(sys.argv[1]);target=('127.0.0.1',int(sys.argv[2]));sel=selectors.DefaultSelector()
front=socket.socket(family,socket.SOCK_DGRAM);front.bind(('10.241.0.1' if family==socket.AF_INET else 'fd42:241::1',443));sel.register(front,selectors.EVENT_READ,None)
routes={}
while True:
 for key,_ in sel.select():
  data,peer=key.fileobj.recvfrom(65535)
  if key.fileobj is front:
   if peer not in routes:
    back=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);back.bind(('127.0.0.1',0));back.connect(target);routes[peer]=back;sel.register(back,selectors.EVENT_READ,peer)
   routes[peer].send(data)
  else:front.sendto(data,key.data)
''')
    (ROOT / 'source-echo.py').write_text('''import socket,json
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('127.0.0.1',24445))
while True:
 data,peer=s.recvfrom(65535);print(json.dumps(dict(peer=peer,payload=data.hex())),flush=True);s.sendto(data,peer)
''')
    (ROOT / 'source-pump.py').write_text('''import socket,time,json,sys
from pathlib import Path
root=Path(sys.argv[1]);s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(.15);seq=0;pending={}
while True:
 payload=('source-'+sys.argv[2]+'-'+str(seq)).encode();seq+=1;pending[payload]=(root/'phase').read_text();s.sendto(payload,('127.0.0.1',24440))
 try:
  data=s.recv(65535)
  if data in pending: print(json.dumps(dict(phase=pending.pop(data),payload=data.hex())),flush=True)
 except socket.timeout:pass
 time.sleep(.05)
''')
    spawn(RELAY, 'upstream', 'python3', ROOT / 'source-echo.py')
    (ROOT / 'landing.json').write_text(json.dumps(dict(key_file=str(ROOT/'key'),listen=['127.0.0.1:7443'],upstream='127.0.0.1:24445',deduplicate=False)))
    spawn(RELAY, 'landing', ROOT/'xrelay', 'server', ROOT/'landing.json')
    fixture = subprocess.Popen(['ip','netns','exec',RELAY,str(ROOT/'relay_fixture'),'127.0.0.1:7443',str(ROOT/'relay-key')],stdout=subprocess.PIPE,text=True)
    processes.append(fixture)
    port=fixture.stdout.readline().strip().rsplit(':',1)[1]
    results={}
    for family,af,remote,old,new in [(4,2,'10.241.0.1:443','10.241.0.2','10.241.0.3'),(6,10,'[fd42:241::1]:443','fd42:241::2','fd42:241::3')]:
        bridge=spawn(RELAY,'bridge'+str(family),'python3',ROOT/'source-bridge.py',af,port)
        config=dict(key_file=str(ROOT/'key'),relay_key_file=str(ROOT/'relay-key'),listen='127.0.0.1:24440',groups=[dict(name='one',entries=[remote])],max_lanes_per_entry=1,max_active_groups=1,deduplicate=False)
        (ROOT/'client.json').write_text(json.dumps(config))
        client=spawn(CLIENT,'client',ROOT/'xrelay','client',ROOT/'client.json')
        phase('source-before-'+str(family))
        pump=spawn(CLIENT,'pump','python3',ROOT/'source-pump.py',ROOT,family)
        wait(lambda: echo_count('source-before-'+str(family)) >= 20,15)
        before=events('client');old_ids={e['lane'] for e in before if e.get('event')=='lane'}
        claims=[e for e in before if e.get('event')=='claim'];assert len(claims)==1
        session=claims[0]['session']
        assert any(e.get('event')=='selected' and e['session']==session for e in before)
        args=['ip','-n',CLIENT]+(['-6'] if family==6 else [])+['addr']
        subprocess.check_call(args+['add',new+('/64' if family==6 else '/24'),'dev','cr']+(['nodad'] if family==6 else []))
        subprocess.check_call(args+['del',old+('/64' if family==6 else '/24'),'dev','cr'])
        phase('source-after-'+str(family))
        try:
            wait(lambda: echo_count('source-after-'+str(family)) >= 20,18)
            wait(lambda: any(e.get('event')=='stats' for e in events('client')),6)
            after=events('client')
            fresh={e['lane'] for e in after if e.get('event')=='lane' and new in e.get('local','')}
            assert len(old_ids)==2 and len(fresh)==2 and fresh.isdisjoint(old_ids), (fresh,old_ids)
            assert {e['lane'] for e in after if e.get('event')=='lane'} == old_ids | fresh
            assert any(e.get('event')=='selected' and e['session']==session and set(e['lanes']) <= fresh for e in after)
            claims=[e for e in after if e.get('event')=='claim'];assert len(claims)==1 and claims[0]['session']==session
            peers={tuple(e['peer']) for e in events('upstream') if bytes.fromhex(e['payload']).startswith(('source-'+str(family)+'-').encode())}
            assert len(peers)==1,peers
            stats=[e for e in after if e.get('event')=='stats'];assert all(e['lanes']<=2 for e in stats),stats
            results[str(family)]=dict(before=echo_count('source-before-'+str(family)),after=echo_count('source-after-'+str(family)),fresh_lanes=len(fresh),upstream_peers=len(peers))
        except AssertionError as error:
            results[str(family)]=dict(error=str(error),after=echo_count('source-after-'+str(family)))
        finally:
            for process in [pump,client,bridge]:
                process.terminate();process.wait(timeout=3);processes.remove(process)
            (ROOT/('client-source-'+str(family)+'.log')).write_text((ROOT/'client.log').read_text())
            (ROOT/('pump-source-'+str(family)+'.log')).write_text((ROOT/'pump.log').read_text())
    (ROOT/'results.json').write_text(json.dumps(results,indent=2))
    assert all('error' not in value for value in results.values()),results
    print('PASS client source replacement',json.dumps(results),flush=True)


try:
    if sys.argv[5:] == ['client-source']:
        client_source_replace()
        sys.exit(0)
    hosts()
    for key in ['key', 'relay-key']:
        (ROOT / key).write_bytes(os.urandom(32))
    (ROOT / 'echo.py').write_text('''import json,socket,selectors,sys
sel=selectors.DefaultSelector()
addresses=[(socket.AF_INET,'127.0.0.1',24445)] if len(sys.argv)>1 else [(socket.AF_INET,'10.242.0.2',443),(socket.AF_INET,'10.242.0.3',443),(socket.AF_INET6,'fd42:242::2',443),(socket.AF_INET6,'fd42:242::3',443)]
for family,ip,port in addresses:
 s=socket.socket(family,socket.SOCK_DGRAM);s.bind((ip,port));sel.register(s,selectors.EVENT_READ)
while True:
 for key,_ in sel.select():
  data,peer=key.fileobj.recvfrom(65535)
  if data:
   print(json.dumps(dict(peer=peer,payload=data.hex())),flush=True);key.fileobj.sendto(data,peer)
''')
    raw_echo = spawn(LANDING, 'raw-echo', 'python3', ROOT / 'echo.py')
    relay_config = dict(key_file=str(ROOT/'relay-key'), object=str(ROOT/'relay.o'), pin_directory=str(ROOT/'bpf/relay'), interfaces=['rc','rs'], quota_command=['true'], endpoints=[dict(listen='0.0.0.0:443',upstream='landing.example.net:443'),dict(listen='[::]:443',upstream='landing.example.net:443')])
    (ROOT/'relay.json').write_text(json.dumps(relay_config))
    daemon = spawn(RELAY, 'relay', ROOT/'xrelay', 'relay', ROOT/'relay.json')
    wait(lambda: any(e.get('event') == 'relay_dns' for e in events('relay')), 10)
    for family in [4,6]:
        targets = ['10.241.0.1:443','10.241.0.10:443'] if family == 4 else ['[fd42:241::1]:443','[fd42:241::10]:443']
        print(command(CLIENT,ROOT/'address_probe','relay',ROOT/'relay-key',*targets),flush=True)
        local = ['10.242.0.2:443','10.242.0.3:443'] if family == 4 else ['[fd42:242::2]:443','[fd42:242::3]:443']
        print(command(LANDING,ROOT/'address_probe','pktinfo',ROOT/'key',*local),flush=True)
    raw_echo.terminate(); raw_echo.wait(timeout=3); processes.remove(raw_echo)
    upstream = spawn(LANDING,'upstream','python3',ROOT/'echo.py','upstream')
    landing_config = dict(key_file=str(ROOT/'key'), listen=['0.0.0.0:443','[::]:443'],upstream='127.0.0.1:24445',deduplicate=False)
    (ROOT/'landing.json').write_text(json.dumps(landing_config))
    spawn(LANDING,'landing',ROOT/'xrelay','server',ROOT/'landing.json')
    time.sleep(.2)
    for family in [4,6]:
        targets = ['10.242.0.2:443','10.242.0.3:443'] if family == 4 else ['[fd42:242::2]:443','[fd42:242::3]:443']
        print(command(RELAY,ROOT/'address_probe','landing',ROOT/'key',*targets),flush=True)
    client_config = dict(key_file=str(ROOT/'key'),relay_key_file=str(ROOT/'relay-key'),listen='127.0.0.1:24440',groups=[dict(name='relay-a',entries=['relay.example.net:443'])],max_lanes_per_entry=2,max_active_groups=1,deduplicate=False)
    (ROOT/'client.json').write_text(json.dumps(client_config))
    spawn(CLIENT,'client',ROOT/'xrelay','client',ROOT/'client.json')
    (ROOT/'pump.py').write_text('''import json,socket,time,sys
from pathlib import Path
root=Path(sys.argv[1]);s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(.5)
seq=0
while True:
 payload=b'address:'+str(seq).encode();s.sendto(payload,('127.0.0.1',24440));seq+=1
 try:
  data=s.recv(65535);assert data.startswith(b'address:');print(json.dumps(dict(phase=(root/'phase').read_text(),payload=data.hex())),flush=True)
 except socket.timeout:pass
 time.sleep(.1)
''')
    phase('initial')
    spawn(CLIENT,'pump','python3',ROOT/'pump.py',ROOT)
    wait(lambda: echo_count('initial') >= 20,15)
    assert any('[' in e.get('remote','') for e in events('client') if e.get('event') == 'lane')
    phase('landing-dns')
    hosts(landing='3')
    wait(lambda: {e.get('landing') for e in events('relay') if e.get('event')=='relay_binding' and e.get('epoch')==2} >= {'10.242.0.3:443','[fd42:242::3]:443'})
    wait(lambda: echo_count('landing-dns') >= 20)
    phase('landing-address-loss')
    address(LANDING,'del','sr','10.242.0.2','fd42:242::2')
    wait(lambda: echo_count('landing-address-loss') >= 20,20)
    phase('relay-dns')
    hosts(relay='10',landing='3')
    wait(lambda: {e.get('remote') for e in events('client') if e.get('event')=='lane'} >= {'10.241.0.10:443','[fd42:241::10]:443'},40)
    wait(lambda: echo_count('relay-dns') >= 30,20)
    phase('relay-address-loss')
    address(RELAY,'del','rc','10.241.0.1','fd42:241::1')
    wait(lambda: echo_count('relay-address-loss') >= 20,20)
    old_ips=[ipaddress.ip_address(ip).packed for ip in ['10.241.0.1','fd42:241::1']]
    assert all(not any(key_bytes(e)[4:4+len(ip)]==ip for ip in old_ips) for e in maps('listeners'))
    assert all(not any(key_bytes(e)[20:20+len(ip)]==ip for ip in old_ips) for e in maps('flows'))
    phase('nat-source-loss')
    address(RELAY,'add','rs','10.242.0.10','fd42:242::10')
    address(RELAY,'del','rs','10.242.0.1','fd42:242::1')
    wait(lambda: echo_count('nat-source-loss') >= 20,25)
    wait(lambda: {e.get('nat','').split(']:')[0]+']' if e.get('nat','').startswith('[') else e.get('nat','').split(':')[0] for e in events('relay') if e.get('event')=='relay_binding'} >= {'10.242.0.10','[fd42:242::10]'},25)
    old_nat=[ipaddress.ip_address(ip).packed for ip in ['10.242.0.1','fd42:242::1']]
    assert all(not any(key_bytes(e)[20:20+len(ip)]==ip for ip in old_nat) for e in maps('flows'))
    phase('dns-failure-stall')
    (ROOT/'hosts').write_text('127.0.0.1 localhost\n')
    time.sleep(45)
    assert echo_count('dns-failure-stall') >= 100, 'forwarding stopped during DNS failure/stall'
    assert 'retain last good answer' in (ROOT/'client.log').read_text(), 'client did not exercise failed DNS'
    assert 'retain last good answer' in (ROOT/'relay.log').read_text(), 'relay did not exercise failed DNS'
    peers={tuple(e['peer']) for e in events('upstream') if bytes.fromhex(e['payload']).startswith(b'address:')}
    assert len(peers)==1, peers
    results={name:echo_count(name) for name in ['initial','landing-dns','landing-address-loss','relay-dns','relay-address-loss','nat-source-loss','dns-failure-stall']}
    results['stable_upstream_peers']=len(peers)
    (ROOT/'results.json').write_text(json.dumps(results,indent=2))
    print('PASS lifecycle',json.dumps(results),flush=True)
finally:
    for process in reversed(processes):
        if process.poll() is None: process.terminate()
    for process in processes:
        try: process.wait(timeout=4)
        except subprocess.TimeoutExpired: process.kill();process.wait()
    for file in files:file.close()
