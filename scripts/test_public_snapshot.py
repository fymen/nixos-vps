"""Guard the credential-free default input and non-deployable example."""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PublicSnapshotTests(unittest.TestCase):
    def test_flake_declares_the_local_non_flake_input(self):
        source = (ROOT / "flake.nix").read_text()
        inputs = re.search(r"\bvps-secrets\s*=\s*\{([^{}]*)\}", source)
        self.assertIsNotNone(inputs, "Missing vps-secrets input declaration")
        body = re.sub(r"#.*", "", inputs.group(1))
        self.assertEqual(
            dict(re.findall(r'(\w+)\s*=\s*([^;]+);', body)),
            {"url": '"path:./secret-input"', "flake": "false"},
        )

    def test_lock_resolves_the_default_to_only_the_local_example(self):
        lock = json.loads((ROOT / "flake.lock").read_text())
        nodes = lock["nodes"]
        input_ref = nodes[lock["root"]]["inputs"]["vps-secrets"]
        node = nodes[input_ref]
        expected = {"type": "path", "path": "./secret-input"}
        self.assertIs(node["flake"], False)
        self.assertEqual(node["original"], expected)
        self.assertEqual(node["locked"], expected)

    def test_default_parameters_explicitly_mark_the_example(self):
        parameters = json.loads(
            (ROOT / "secret-input/site/parameters.json").read_text()
        )
        self.assertIs(parameters["example"], True)
