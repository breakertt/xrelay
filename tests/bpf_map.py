"""Read the maps of one relay, even when other suites use the same map names."""
import json
from pathlib import Path
import subprocess
import sys


def map_id(pid, name):
    for fd in Path(f'/proc/{pid}/fdinfo').iterdir():
        try:
            lines = fd.read_text().splitlines()
        except FileNotFoundError:
            continue  # A short-lived socket closed during the scan.
        for line in lines:
            if line.startswith('map_id:'):
                ident = line.split()[1]
                info = subprocess.check_output(['bpftool', '-j', 'map', 'show', 'id', ident])
                if json.loads(info)['name'] == name:
                    return ident
    raise LookupError(f'{name} map missing from relay {pid}')


if __name__ == '__main__':
    print(map_id(*sys.argv[1:]))
