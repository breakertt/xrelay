#!/usr/bin/env python3
"""Real XDP lifecycle checks in private namespaces. Payloads are synthetic."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

root=Path(sys.argv[1]); client,relay,landing=sys.argv[2:]
processes=[]; logs=[]; serial=0
unit=None

def run(ns,*args,check=True):
    return subprocess.run(['ip','netns','exec',ns,*map(str,args)],check=check,capture_output=True,text=True,timeout=15)

def spawn(ns,name,*args):
    log=(root/(name+'.log')).open('w');logs.append(log)
    p=subprocess.Popen(['ip','netns','exec',ns,*map(str,args)],stdout=log,stderr=log);processes.append(p)
    return p

def wait(predicate,seconds=10):
    until=time.monotonic()+seconds
    while not predicate():
        assert time.monotonic()<until,'condition timed out'
        time.sleep(.03)

def events(name):
    result=[]
    for line in (root/(name+'.log')).read_text().splitlines():
        try:result.append(json.loads(line))
        except ValueError:pass
    return result

def action(command):
    global serial
    serial+=1;seq=str(serial);(root/'peer.command').write_text(seq+' '+command)
    wait(lambda:any(e.get('seq')==seq for e in events('peer')))
    return next(e for e in events('peer') if e.get('seq')==seq)['ok']

def attached():
    return [i.get('xdp',{}).get('prog',{}).get('id') for i in json.loads(run(relay,'ip','-j','-d','link','show').stdout) if i['ifname'] in ['rc','rs']]

def start(name):
    p=spawn(relay,name,root/'xrelay','relay',root/'relay.json')
    wait(lambda:p.poll() is not None or any(e.get('event')=='relay_stats' for e in events(name)))
    assert p.poll() is None,(name,(root/(name+'.log')).read_text())
    return p

def refuse(name,config=None):
    if config is None:config=root/'relay.json'
    result=run(relay,root/'xrelay','relay',config,check=False)
    (root/(name+'.log')).write_text(result.stdout+result.stderr)
    assert result.returncode!=0,(name,'accepted unsafe startup')

try:
    (root/'key').write_bytes(os.urandom(32));(root/'quota').write_text('allow\n')
    config=dict(key_file=str(root/'key'),object=str(root/'relay.o'),pin_directory=str(root/'bpf/relay'),
                interfaces=['rc','rs'],quota_command=['grep','-qx','allow',str(root/'quota')],
                endpoints=[dict(listen='192.0.2.1:443',upstream='10.242.0.2:443')])
    (root/'relay.json').write_text(json.dumps(config))
    # An optional object from a different map ABI must fail before attachment.
    if (root/'old-relay.o').exists():
        old=dict(config,object=str(root/'old-relay.o'))
        (root/'old.json').write_text(json.dumps(old));refuse('old-abi',root/'old.json')
        assert attached()==[None,None],attached()
        assert 'ABI' in (root/'old-abi.log').read_text()
        print('PASS incompatible map ABI refused before attach',flush=True)
    (root/'echo.py').write_text('''import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('10.242.0.2',443))
while True:
 d,p=s.recvfrom(65535)
 if d:s.sendto(d,p)
''')
    spawn(landing,'echo','python3',root/'echo.py')
    p=start('relay-first');before=attached();assert all(before),before
    refuse('concurrent');assert attached()==before
    spawn(client,'peer',root/'interface_probe','192.0.2.1:443',root/'key','192.0.2.2:40000',root/'peer.command','lifecycle')
    assert action('auth');assert action('business')
    p.kill();p.wait();time.sleep(3.2)
    assert not action('business'),'SIGKILL gate did not expire'
    # Runtime metadata survives the crash. Unknown pins are never removed.
    run(relay,'bpftool','map','pin','pinned',root/'bpf/relay/maps/flows',root/'bpf/relay/unknown')
    refuse('unknown-pins');assert (root/'bpf/relay/unknown').exists()
    assert attached()==before
    (root/'bpf/relay/unknown').unlink()  # Test-owned kernel pin only.
    # A replaced attachment must never be detached by stale recovery.
    run(relay,'ip','link','set','dev','rc','xdpdrv','off')
    run(relay,'ip','link','set','dev','rc','xdpdrv','obj',root/'pass.o','sec','xdp.frags')
    foreign=attached()[0];assert foreign and foreign!=before[0]
    refuse('foreign-stale');assert attached()[0]==foreign
    run(relay,'ip','link','set','dev','rc','xdpdrv','off')
    # Quota missing after restart: fresh maps, closed gate, empty bindings.
    (root/'quota').rename(root/'quota-unavailable');p=start('relay-denied')
    assert not action('business')
    flows=json.loads(run(relay,'bpftool','-j','map','dump','pinned',root/'bpf/relay/maps/flows').stdout)
    assert flows==[],flows
    assert not events('relay-denied')[-1].get('allowed',True)
    print('PASS concurrent/unknown/foreign refusal, SIGKILL deadline and quota unavailable restart',flush=True)
    (root/'quota').write_text('allow\n');time.sleep(1.2)
    assert not action('business'),'restart retained an authorization'
    assert action('auth');assert action('business')
    (root/'loaded-flows-map.json').write_text(run(relay,'bpftool','-j','map','show','pinned',root/'bpf/relay/maps/flows').stdout)
    # The existing exact 8000-byte unrelated UDP checks include an open and closed gate.
    passthrough=run(relay,'python3',root/'tests/unrelated-port.py',relay,client,root/'quota','192.0.2.1')
    (root/'unrelated-port.log').write_text(passthrough.stdout+passthrough.stderr)
    p.terminate();assert p.wait(timeout=5)==0
    assert attached()==[None,None],attached();assert not (root/'bpf/relay').exists()
    if os.environ.get('XRELAY_TEST_SYSTEMD') == '1':
        unit=os.environ.get('XRELAY_TEST_UNIT','xrelay-acceptance-'+str(os.getpid())+'.service')
        keeper=str(os.getpid())
        def host(*args,check=True):
            return subprocess.run(['nsenter','-t','1','-m','-n',*map(str,args)],check=check,capture_output=True,text=True,timeout=15)
        enter=['nsenter','-t',keeper,'-m','-n','ip','netns','exec',relay]
        cleanup=' '.join(enter+[str(root/'xrelay'),'relay-cleanup',str(root/'relay.json')])
        launch=host('systemd-run','--unit='+unit,'--service-type=exec',
                    '--property=Restart=on-failure','--property=RestartSec=1',
                    '--property=RuntimeDirectory='+unit.removesuffix('.service'),
                    '--property=RuntimeDirectoryPreserve=yes',
                    '--property=ExecStopPost='+cleanup,
                    '--setenv=PATH='+os.environ['PATH'],
                    '--setenv=XRELAY_HEALTH_FILE='+str(root/'health.json'),
                    *enter,root/'xrelay','relay',root/'relay.json')
        (root/'systemd-launch.log').write_text(launch.stdout+launch.stderr)
        wait(lambda:all(attached()))
        assert action('auth');assert action('business')
        wait(lambda:(root/'health.json').exists() and json.loads((root/'health.json').read_text()).get('active_lanes',0)>=1)
        health=json.loads((root/'health.json').read_text())
        assert health['quota_gate'] and health['active_lanes']>=1,health
        assert not any(key in json.dumps(health) for key in ['token','secret','key_file'])
        original=attached()
        host('systemctl','kill','--signal=SIGKILL',unit)
        wait(lambda:all(attached()) and attached()!=original,15)
        assert not action('business'),'systemd restart retained authorization'
        assert action('auth');assert action('business')
        status=host('systemctl','show',unit,'-p','NRestarts','-p','ActiveState','-p','RuntimeDirectoryPreserve','-p','ExecStopPost')
        (root/'systemd-status.log').write_text(status.stdout)
        assert 'NRestarts=1' in status.stdout,status.stdout
        host('systemctl','stop',unit)
        wait(lambda:attached()==[None,None])
        assert not (root/'bpf/relay').exists()
        (root/'systemd-journal.log').write_text(host('journalctl','--no-pager','-u',unit).stdout)
        print('PASS actual systemd SIGKILL restart, retained runtime and ExecStopPost cleanup',flush=True)
    # Unknown pin directories without owner metadata are also refused.
    (root/'bpf/relay').mkdir();refuse('unowned-directory');assert (root/'bpf/relay').exists()
    (root/'bpf/relay').rmdir()
    # An ordinary fresh foreign program remains attached after failed startup.
    run(relay,'ip','link','set','dev','rc','xdpdrv','obj',root/'pass.o','sec','xdp.frags')
    foreign=attached()[0];refuse('foreign-fresh');assert attached()[0]==foreign
    print('PASS reauthentication, SIGTERM cleanup and UDP8443 passthrough',flush=True)
finally:
    if unit is not None:
        host('systemctl','stop',unit,check=False)
        host('systemctl','reset-failed',unit,check=False)
        host('rmdir','/run/'+unit.removesuffix('.service'),check=False)
    for p in processes:
        if p.poll() is None:p.terminate()
    for p in processes:
        try:p.wait(timeout=4)
        except subprocess.TimeoutExpired:p.kill();p.wait()
    for log in logs:log.close()
