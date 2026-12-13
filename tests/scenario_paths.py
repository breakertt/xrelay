#!/usr/bin/env python3
"""Exercise scenario helpers through a real authenticated XDP relay and landing."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from scenarios import Client, Relay

root=Path(sys.argv[1])

def wait(predicate):
    until=time.monotonic()+15
    while not predicate():
        assert time.monotonic()<until,'scenario condition timed out'
        time.sleep(.03)

if len(sys.argv)==2:
    # This branch runs in the client namespace. No authenticated fixture is started.
    output=root/'scenario-results';output.mkdir()
    args=argparse.Namespace(binary=str(root/'xrelay'),key=str(root/'key'),
                            relay_key=str(root/'relay-key'),output=str(output))
    paths=[Relay('192.0.2.1:443',701,.005),Relay('[fd42:248::1]:443',702,.005)]
    client=None
    try:
        assert all(path.auth is None for path in paths),'private fixture entered real relay acceptance'
        client=Client(args,'real-scenario',[p.address for p in paths],k=1,pool=1,
                      deduplicate=True,group_entries=[[p.address for p in paths]])
        wait(lambda:any(e.get('event')=='selected' for e in client.events()))
        wait(lambda:len({e['lane'] for e in client.events() if e.get('event')=='mapping'})>=2)
        probe=subprocess.Popen([str(root/'quic-probe'),'client','%s:%d'%client.address,'16777216'],
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        time.sleep(.3);assert probe.poll() is None,'transfer ended before mapping rotation'
        paths[0].rotate.set();paths[1].rotate.set()
        out,error=probe.communicate(timeout=65)
        (output/'quic.log').write_text(out+error)
        assert probe.returncode==0,(out,error)
        result=json.loads(out);assert result['bytes']==16777216,result
        mappings=[e for e in client.session_events() if e.get('event')=='mapping']
        assert any(e.get('old') and e['old']!=e['new'] for e in mappings),mappings
        result.update(case='real-scenario-xdp-dual-stack-rebind',authenticated_fixture=False,
                      mapping_changes=sum(bool(e.get('old')) for e in mappings))
        (output/'result.json').write_text(json.dumps(result,indent=2))
        print(json.dumps(result),flush=True)
    finally:
        if client:client.close()
        for path in paths:path.close()
else:
    client_ns,relay_ns,landing_ns=sys.argv[2:]
    processes=[];logs=[]
    def spawn(ns,name,*args):
        log=(root/(name+'.log')).open('w');logs.append(log)
        p=subprocess.Popen(['ip','netns','exec',ns,*map(str,args)],stdout=log,stderr=log)
        processes.append(p);return p
    try:
        for name in ['key','relay-key']:(root/name).write_bytes(os.urandom(32))
        relay=dict(key_file=str(root/'relay-key'),object=str(root/'relay.o'),pin_directory=str(root/'bpf/relay'),
                   interfaces=['rc','rs'],quota_command=['true'],endpoints=[
                       dict(listen='192.0.2.1:443',upstream='10.242.0.2:443'),
                       dict(listen='[fd42:248::1]:443',upstream='[fd42:242::2]:443')])
        landing=dict(key_file=str(root/'key'),listen=['0.0.0.0:443','[::]:443'],upstream='127.0.0.1:24445')
        for name,value in [('relay',relay),('landing',landing)]:
            (root/(name+'.json')).write_text(json.dumps(value))
        spawn(landing_ns,'quic-server',root/'quic-probe','server','127.0.0.1:24445')
        spawn(landing_ns,'landing',root/'xrelay','server',root/'landing.json')
        daemon=spawn(relay_ns,'relay',root/'xrelay','relay',root/'relay.json')
        wait(lambda:'relay_stats' in (root/'relay.log').read_text())
        assert daemon.poll() is None
        subprocess.run(['ip','netns','exec',client_ns,'python3',__file__,str(root)],check=True,timeout=90)
        records=[json.loads(line) for line in (root/'relay.log').read_text().splitlines() if line.startswith('{')]
        bindings=[e for e in records if e.get('event')=='relay_binding']
        assert len(bindings)>=4,bindings
        (root/'real-relay-bindings.json').write_text(json.dumps(bindings,indent=2))
        print('PASS scenario helpers use actual XDP relay authentication, both families, and fresh auth after mapping rotation',flush=True)
    finally:
        for p in processes:
            if p.poll() is None:p.terminate()
        for p in processes:
            try:p.wait(timeout=4)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        for log in logs:log.close()
