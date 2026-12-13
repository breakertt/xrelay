#!/usr/bin/env python3
"""Run real QUIC across xrelay; the remote upstream must run quic-probe server."""
import argparse
import json
from pathlib import Path
import subprocess
import time
from scenarios import Client, Relay


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--binary',required=True)
    p.add_argument('--key',required=True)
    p.add_argument('--relay-key',required=True)
    p.add_argument('--quic',required=True)
    p.add_argument('--server',required=True)
    p.add_argument('--server6',required=True)
    p.add_argument('--output',required=True)
    args=p.parse_args()
    Path(args.output).mkdir(parents=True,exist_ok=True)
    results=[]
    for mode in ['single-group','adaptive','rebind']:
        relay=None
        if mode=='rebind':
            relay=Relay(args.server,700,.02)
            entries=[relay.address]
        else:
            entries=[args.server,args.server6]
        client=Client(args,'quic-'+mode,entries,k=1 if mode=='single-group' else 2,deduplicate=True,group_entries=[entries])
        try:
            deadline=time.monotonic()+10
            expected=1  # The two address families belong to one machine.
            while True:
                selections=[e for e in client.events() if e.get('event')=='selected']
                if selections and len(selections[-1]['lanes'])==expected:break
                assert time.monotonic()<deadline,'selection not ready'
                time.sleep(.02)
            size=16777216 if relay else 4194304
            process=subprocess.Popen([args.quic,'client','%s:%d'%client.address,str(size)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            if relay:
                time.sleep(.3)
                assert process.poll() is None,'QUIC transfer ended before NAT change'
                relay.rotate.set()
            out,err=process.communicate(timeout=65)
            (Path(args.output)/f'quic-{mode}-probe.log').write_text(out+err)
            assert process.returncode==0,(mode,out,err)
            value=json.loads(out)
            assert value['bytes']==size
            value['case']=mode
            if relay:
                maps=[e for e in client.session_events() if e.get('event')=='mapping']
                assert len(maps)>=2 and maps[-1]['new']!=maps[0]['new']
                value['mapping_changes']=len(maps)-1
            results.append(value)
            print(json.dumps(value),flush=True)
            (Path(args.output)/'results.json').write_text(json.dumps(results,indent=2))
        finally:
            client.close()
            if relay:relay.close()


if __name__=='__main__':main()
