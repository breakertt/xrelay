#!/usr/bin/env python3
"""Read the existing monthly quota and firewall state. Never change either."""
import argparse
import datetime
import json
import shlex
import subprocess
import sys
import time


def monthly_bytes(document, interfaces, now, max_age):
    current = datetime.datetime.fromtimestamp(now)
    found = {}
    for interface in document['interfaces']:
        name = interface['name']
        if name not in interfaces:
            continue
        age = now - interface['updated']['timestamp']
        if not 0 <= age <= max_age:
            raise ValueError(f'{name}: vnStat data is stale or from the future')
        month = [row for row in interface['traffic']['month']
                 if row['date']['year'] == current.year and row['date']['month'] == current.month]
        if len(month) != 1:
            raise ValueError(f'{name}: current month is missing or duplicated')
        rx, tx = month[0]['rx'], month[0]['tx']
        if not isinstance(rx, int) or not isinstance(tx, int) or min(rx, tx) < 0:
            raise ValueError(f'{name}: invalid counters')
        found[name] = rx + tx
    if set(found) != set(interfaces):
        raise ValueError('a configured interface is missing from vnStat')
    return sum(found.values())


def blocked(rules, chain):
    jumps = set()
    for line in rules.splitlines():
        if not line.startswith('-A '):
            continue
        fields = shlex.split(line)
        if '-j' in fields:
            jumps.add((fields[1], fields[fields.index('-j') + 1]))
    return (chain, 'DROP') in jumps and any(
        (hook, chain) in jumps for hook in ('INPUT', 'OUTPUT', 'FORWARD'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--interfaces', nargs='+', required=True)
    parser.add_argument('--limit-bytes', type=int, required=True)
    parser.add_argument('--block-chain', default='TRAFFIC_BLOCK',
                        help='iptables quota chain (default: %(default)s)')
    parser.add_argument('--max-age', type=int, default=900,
                        help='maximum vnStat database age in seconds (default: 900)')
    args = parser.parse_args()
    if args.limit_bytes <= 0 or args.max_age <= 0:
        raise ValueError('limit and max-age must be positive')
    for tool in ('iptables-save', 'ip6tables-save'):
        rules = subprocess.check_output([tool], text=True, timeout=0.4)
        if blocked(rules, args.block_chain):
            raise ValueError(f'quota chain {args.block_chain} is active')
    document = json.loads(subprocess.check_output(['vnstat', '--json', 'm'], text=True, timeout=0.5))
    used = monthly_bytes(document, args.interfaces, time.time(), args.max_age)
    if used >= args.limit_bytes:
        raise ValueError(f'monthly quota reached: {used} >= {args.limit_bytes}')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(f'xrelay quota closed: {error}', file=sys.stderr)
        sys.exit(1)
