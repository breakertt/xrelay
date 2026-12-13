#!/usr/bin/env python3
"""Synthetic quota adapter fixtures. No host counters or firewall rules change."""
import datetime
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('quota', Path(__file__).parents[1] / 'quota-check.py')
quota = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quota)


class QuotaTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.datetime(2026, 11, 1, 1).timestamp()
        self.document = {'interfaces': [{'name': 'eth0', 'updated': {'timestamp': self.now},
            'traffic': {'month': [{'date': {'year': 2026, 'month': 11}, 'rx': 100, 'tx': 200},
                                  {'date': {'year': 2026, 'month': 10}, 'rx': 999999, 'tx': 999999}]}}]}

    def test_current_month_and_no_double_count(self):
        self.assertEqual(quota.monthly_bytes(self.document, ['eth0'], self.now, 900), 300)

    def test_missing_stale_future_and_rollover_close(self):
        for interfaces, now in [(['missing'], self.now), (['eth0'], self.now + 901),
                                (['eth0'], self.now - 1), (['eth0'], self.now + 86400 * 31)]:
            with self.assertRaises(ValueError):
                quota.monthly_bytes(self.document, interfaces, now, 900)

    def test_active_and_orphan_firewall_chains(self):
        drop = '-A MONTHLY -j DROP\n'
        self.assertFalse(quota.blocked(drop, 'MONTHLY'))
        self.assertFalse(quota.blocked('-A INPUT -j MONTHLY\n', 'MONTHLY'))
        self.assertFalse(quota.blocked(drop + '-A INPUT -j MONTHLY_BACKUP\n', 'MONTHLY'))
        self.assertFalse(quota.blocked(drop + '-A INPUT -m comment --comment "-j MONTHLY" -j ACCEPT\n', 'MONTHLY'))
        for chain in ['INPUT', 'OUTPUT', 'FORWARD']:
            self.assertTrue(quota.blocked(drop + f'-A {chain} -j MONTHLY\n', 'MONTHLY'))


if __name__ == '__main__':
    unittest.main()
