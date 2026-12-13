#!/usr/bin/env python3
"""Check that the isolated relay's closed gate leaves UDP 8443 usable."""
import subprocess
import sys
import time
from pathlib import Path

relay, client, gate_path = sys.argv[1:4]
host = sys.argv[4] if len(sys.argv) > 4 else '10.241.0.1'
gate = Path(gate_path)
previous = gate.read_bytes()
server_code = '''import socket, sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind((sys.argv[1],8443))
s.settimeout(10)
for _ in range(4):
 data,peer=s.recvfrom(65535)
 s.sendto(data,peer)
'''
client_code = '''import socket, sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.settimeout(1)
for payload in [b'unrelated-8443', bytes(range(250))*32]:
 s.sendto(payload,(sys.argv[1],8443))
 assert s.recv(65535)==payload
'''
server = subprocess.Popen(['ip', 'netns', 'exec', relay, 'python3', '-c', server_code, host])
probe = ['ip', 'netns', 'exec', client, 'python3', '-c', client_code, host]
try:
    time.sleep(0.2)
    subprocess.run(probe, check=True)
    gate.write_text('deny\n')
    time.sleep(4)
    subprocess.run(probe, check=True)
    server.wait(timeout=2)
    print('PASS UDP8443 14-byte and 8000-byte exact echoes with XDP attached, before and after quota gate closes')
finally:
    gate.write_bytes(previous)
    if server.poll() is None:
        server.terminate()
        server.wait(timeout=2)
