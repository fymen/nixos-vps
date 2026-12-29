"""Ready handoff verification using the actual trusted gate and synthetic API."""
import copy
import io
import json
import os
from contextlib import redirect_stdout, redirect_stderr
import unittest
from unittest.mock import patch

import ready_handoff as ready
import test_racknerd_merge as fixtures

HEAD, BASE = fixtures.HEAD, fixtures.BASE
gate = ready.gate


class ReadyTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ActuatorTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.case.pr["draft"] = True

    def cli(self, head=HEAD, base=BASE):
        output, errors = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"GH_TOKEN": "synthetic-reader"}, clear=True), \
             patch.object(gate, "GitHub", return_value=self.fixture.gh) as factory, \
             patch.object(ready, "configure_transport"), redirect_stdout(output), redirect_stderr(errors):
            code = ready.run(["--pr", "8", "--head", head, "--base", base, "--ca-file", "/trusted/ca"])
        factory.assert_called_once_with("synthetic-reader", read_only=True)
        return code, json.loads(output.getvalue()) if output.getvalue() else None

    def test_exact_current_auto_ready_candidate(self):
        code, answer = self.cli()
        self.assertEqual(code, 0)
        self.assertEqual(answer["state"], "eligible-for-separately-authorized-ready-transition")
        self.assertIs(answer["protection_verified"], False)
        self.assertEqual(answer["proof"]["evidence"]["attestation"]["mode"], "AUTO")
        self.assertEqual(answer["proof"]["evidence"]["review_comment_id"], 3)
        self.assertTrue(self.fixture.case.pr["draft"])
        self.fixture.merge.assert_not_called()

    def test_no_independent_machine_evidence(self):
        self.fixture.case.reviews.clear()
        self.assertEqual(self.cli(), (1, None))

    def test_untrusted_review_app(self):
        self.fixture.case.reviews[0]["performed_via_github_app"]["id"] = 42
        self.assertEqual(self.cli(), (1, None))

    def test_no_owner_authorization(self):
        self.fixture.case.approvals.clear()
        self.assertEqual(self.cli(), (1, None))

    def test_manual_never_ready_handoff(self):
        f = self.fixture
        f.case.approvals[0]["body"] = gate.MANUAL + gate.scope_hash(f.case.issue) + " HEAD=" + HEAD + " NO-DEPLOY"
        f.case.attestation["mode"] = "MANUAL"
        f.case.reviews[0]["body"] = gate.ATTEST + json.dumps(f.case.attestation)
        self.assertEqual(self.cli(), (1, None))

    def test_ci_rerun_invalidates_old_review(self):
        self.fixture.case.runs[0]["run_attempt"] = 2
        self.assertEqual(self.cli(), (1, None))

    def test_wrong_head_base_or_repo(self):
        self.assertEqual(self.cli(head="a" * 40 if HEAD != "a" * 40 else "e" * 40), (1, None))
        self.assertEqual(self.cli(base="f" * 40), (1, None))
        self.fixture.case.pr["head"]["repo"]["id"] = 42
        self.assertEqual(self.cli(), (1, None))

    def test_wrong_or_stale_status(self):
        self.fixture.statuses[0]["creator"]["login"] = "untrusted-user"
        self.assertEqual(self.cli(), (1, None))
        self.fixture.statuses[0]["creator"]["login"] = "github-actions[bot]"
        self.fixture.statuses[0]["created_at"] = "2000-01-01T00:00:00Z"
        self.assertEqual(self.cli(), (1, None))

    def test_already_ready_or_changed_draft(self):
        self.fixture.case.pr["draft"] = False
        self.assertEqual(self.cli(), (1, None))

    def test_status_changed_between_snapshots(self):
        original = ready.ready_snapshot
        results = []
        def changed(*args):
            answer = original(*args)
            results.append(answer)
            if len(results) == 1:
                self.fixture.statuses[0]["id"] += 1
            return answer
        with patch.object(ready, "ready_snapshot", side_effect=changed):
            self.assertEqual(self.cli(), (1, None))


if __name__ == "__main__":
    unittest.main()
