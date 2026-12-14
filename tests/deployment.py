#!/usr/bin/env python3
"""Check the one deployment layout without installing or starting a service."""
from pathlib import Path
import subprocess
import tempfile
root=Path(__file__).resolve().parents[1]
unit=root/'xrelay@.service'
text=unit.read_text()
assert 'RuntimeDirectory=xrelay-%i' in text
assert 'Restart=on-failure' in text
assert 'ExecStopPost=' not in text and '/sys/fs/bpf' not in text
with tempfile.TemporaryDirectory(prefix='xrelay-unit-') as temp:
    prepared=Path(temp)/'xrelay@.service'
    prepared.write_text(text.replace('/opt/xrelay/xrelay ',str(root/'target/debug/xrelay')+' '))
    subprocess.run(['systemd-analyze','verify',str(prepared)],check=True)
subprocess.run(['bash','-n',str(root/'xrelayctl')],check=True)
print('PASS service syntax, health directory and restart without a cleanup hook')
