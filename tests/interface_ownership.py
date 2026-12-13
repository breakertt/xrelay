#!/usr/bin/env python3
"""Synthetic payloads, two real L2 peers, identical IP/port tuples, both families."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

root=Path(sys.argv[1]); a,b,relay,landing=sys.argv[2:]
processes=[]; logs=[]; serial=0

def run(ns,*args):
    return subprocess.check_output(['ip','netns','exec',ns,*map(str,args)],text=True)

def spawn(ns,name,*args):
    log=(root/(name+'.log')).open('w'); logs.append(log)
    p=subprocess.Popen(['ip','netns','exec',ns,*map(str,args)],stdout=log,stderr=log);processes.append(p)
    return p

def events(name):
    result=[]
    for line in (root/(name+'.log')).read_text().splitlines():
        try:result.append(json.loads(line))
        except ValueError:pass
    return result

def wait(predicate,timeout=8):
    deadline=time.monotonic()+timeout
    while not predicate():
        assert time.monotonic()<deadline,'condition timed out'
        assert all(p.poll() is None for p in processes),[(p.pid,p.poll()) for p in processes]
        time.sleep(.02)

def action(peer,command):
    global serial
    serial+=1; seq=str(serial)
    (root/(peer+'.command')).write_text(seq+' '+command)
    wait(lambda:any(e.get('seq')==seq for e in events(peer)))
    return next(e for e in events(peer) if e.get('seq')==seq)

def assert_echo(peer):
    result=action(peer,'business');assert result['ok'],result
    return result

def dump(name):
    value=json.loads(run(relay,'bpftool','-j','map','dump','pinned',root/'bpf/relay/maps/flows'))
    (root/(name+'.json')).write_text(json.dumps(value,indent=2))
    return value

try:
    macs=[json.loads(run(ns,'ip','-j','link','show','dev',dev))[0]['address'] for ns,dev in [(a,'ca'),(b,'cb')]]
    assert macs[0]!=macs[1],macs
    (root/'peer-macs.json').write_text(json.dumps(macs))
    (root/'key').write_bytes(os.urandom(32))
    config=dict(key_file=str(root/'key'),object=str(root/'relay.o'),pin_directory=str(root/'bpf/relay'),interfaces=['ra','rb','rs'],quota_command=['true'],endpoints=[dict(listen='0.0.0.0:443',upstream='10.242.0.2:443'),dict(listen='[::]:443',upstream='[fd42:242::2]:443')])
    (root/'relay.json').write_text(json.dumps(config))
    (root/'echo.py').write_text('''import socket,selectors,json
sel=selectors.DefaultSelector()
for family,addr in [(socket.AF_INET,'10.242.0.2'),(socket.AF_INET6,'fd42:242::2')]:
 s=socket.socket(family,socket.SOCK_DGRAM);s.bind((addr,443));sel.register(s,selectors.EVENT_READ)
while True:
 for key,_ in sel.select():
  data,peer=key.fileobj.recvfrom(65535)
  if data:
   print(json.dumps(dict(payload=data.decode(),peer=peer)),flush=True);key.fileobj.sendto(data,peer)
''')
    spawn(landing,'echo','python3',root/'echo.py')
    spawn(relay,'relay',root/'xrelay','relay',root/'relay.json')
    wait(lambda:any(e.get('event')=='relay_dns' for e in events('relay')))
    for family,remote,local in [(4,'10.241.0.1:443','10.241.0.2:40000'),(6,'[fd42:241::1]:443','[fd42:241::2]:40000')]:
        for tag,ns in [('a',a),('b',b)]:
            peer=tag+str(family);spawn(ns,peer,root/'interface_probe',remote,root/'key',local,root/(peer+'.command'),peer)
        assert action('a'+str(family),'auth')['ok']
        assert_echo('a'+str(family))
        denied=action('b'+str(family),'business')
        forwarded=any(e['payload']==denied['payload'] for e in events('echo'))
        evidence=dict(family=family,peer_macs=macs,unauthorized_forwarded=forwarded,unauthorized_received=denied['ok'])
        (root/f'before-auth-{family}.json').write_text(json.dumps(evidence,indent=2))
        print(json.dumps(evidence),flush=True)
        assert not forwarded,'unauthorized interface reused another interface binding'
        assert not denied['ok'],denied
        assert action('b'+str(family),'auth')['ok']
        assert_echo('b'+str(family))
        assert action('a'+str(family),'auth')['ok']
        assert_echo('b'+str(family))
        assert action('b'+str(family),'auth')['ok']
        assert_echo('a'+str(family))
        print('PASS distinct ingress authorization and bidirectional renewal',family,flush=True)
    initial=dump('both-live')
    assert len(initial)==8, len(initial)
    indices=json.loads(run(relay,'ip','-j','link','show'))
    rb=next(i['ifindex'] for i in indices if i['ifname']=='rb')
    # Keep B authorized while A expires without any further A control packets.
    time.sleep(35)
    for family in [4,6]:
        assert action('b'+str(family),'auth')['ok'];assert_echo('b'+str(family))
    time.sleep(30)
    for family in [4,6]:
        assert_echo('b'+str(family))
        denied=action('a'+str(family),'business')
        assert not denied['ok'],denied
        assert not any(e['payload']==denied['payload'] for e in events('echo'))
    final=dump('only-b-live')
    assert len(final)==4,len(final)
    for entry in final:
        key=bytes(int(x,16) if isinstance(x,str) else x for x in entry['key'])
        assert len(key)==44
        interface=int.from_bytes(key[40:44],sys.byteorder)
        assert interface in [0,rb],(interface,rb)
    (root/'results.json').write_text(json.dumps(dict(families=[4,6],peer_macs=macs,bindings_both_live=len(initial),bindings_after_a_expiry=len(final),b_bidirectional_after_a_expiry=True),indent=2))
    print('PASS IPv4/IPv6 expiry removes only its owner; B still receives its own replies',flush=True)
finally:
    for p in reversed(processes):
        if p.poll() is None:p.terminate()
    for p in processes:
        try:p.wait(timeout=4)
        except subprocess.TimeoutExpired:p.kill();p.wait()
    for log in logs:log.close()
