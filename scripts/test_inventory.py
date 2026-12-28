"""Verify that the maintained inventory and public example stay aligned."""
import json
from pathlib import Path
import unittest

import inventory

ROOT = Path(__file__).resolve().parents[1]


class InventoryTests(unittest.TestCase):
    def test_only_the_three_maintained_hosts_remain(self):
        expected = {"104-vps", "oracle-vps", "racknerd-vps"}
        self.assertEqual(set(inventory.load()), expected)
        public_site = ROOT / "secret-input/site"
        parameters = json.loads((public_site / "parameters.json").read_text())
        self.assertIs(parameters["example"], True)
        self.assertEqual(set(parameters["hosts"]), expected)
        self.assertEqual(
            {p.name for p in (ROOT / "hosts").iterdir() if p.is_dir()
             and (p / "configuration.nix").is_file()}, expected
        )
        self.assertEqual(
            {p.name for p in (public_site / "hosts").iterdir() if p.is_dir()
             and (p / "hardware-configuration.nix").is_file()}, expected
        )
