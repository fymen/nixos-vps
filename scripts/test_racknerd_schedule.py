"""Scheduler entry-point integration tests using only synthetic API and broker data."""
import copy
from datetime import datetime, timezone, timedelta
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch, Mock

import racknerd_schedule as scheduler
import test_racknerd_merge as fixtures

gate, act = scheduler.gate, scheduler.act
BROKER_CALL = scheduler.Broker.call
HEAD, BASE, MERGED = fixtures.HEAD, fixtures.BASE, fixtures.MERGED


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ActuatorTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f = self.fixture
        self.directory = f.directory
        self.files = f.files
        self.pin = f.pin
        self.scheduler_bytes = Path(scheduler.__file__).read_bytes()
        self.scheduler_pin = hashlib.sha256(self.scheduler_bytes).hexdigest()
        self.files[scheduler.SCHEDULER_PATH] = self.scheduler_bytes
        # Bundle is still exactly the original two files.
        self.bundle = {k: v for k, v in self.files.items() if k in act.FILES}
        self.authorization = [dict(f.owner, body=scheduler.ENABLE + self.scheduler_pin + " NO-DEPLOY")]
        self.rows = [copy.deepcopy(f.case.pr)]
        self.events = []
        self.values = {
            "evidence": {"token": "reader-fake", "installation_id": 11},
            "protection": {"token": "protection-fake", "installation_id": 12},
            "merge": {"token": "merge-mock", "installation_id": 13},
        }
        for role, value in self.values.items():
            value.update(repository_ids=[gate.REPO_ID], permissions=copy.deepcopy(scheduler.ROLE_PERMISSIONS[role]),
                         installation_repository_ids=[gate.REPO_ID],
                         installation_permissions=copy.deepcopy(scheduler.ROLE_PERMISSIONS[role]),
                         repository_selection="selected",
                         expires_at=(datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat())
        f.gh.request.side_effect = self.read_get
        f.gh.pages.side_effect = self.read_pages
        self.addCleanup(patch.stopall)
        patch.object(scheduler.Broker, "call", side_effect=self.broker_call).start()
        patch.object(scheduler, "configure_transport").start()
        patch.object(gate, "GitHub", side_effect=self.client).start()
        patch.object(act, "bundle_files", return_value=self.bundle).start()
        self.child = patch.object(scheduler.subprocess, "run", side_effect=self.child_run).start()
        self.mutation = patch.object(act, "merge_once", side_effect=self.merge_once).start()

    def client(self, token, *, read_only):
        self.assertTrue(read_only)
        return {"reader-fake": self.fixture.gh, "protection-fake": self.fixture.pg}[token]

    def read_get(self, path):
        if path.startswith("/pulls?"):
            self.assertIn("per_page=50", path)
            return copy.deepcopy(self.rows)
        return self.fixture.read_get(path)

    def read_pages(self, path, key=None):
        if path == "/issues/12/comments":
            return copy.deepcopy(self.authorization)
        return self.fixture.read_pages(path, key)

    def broker_call(self, operation, role, token=None):
        self.events.append((operation, role))
        if operation == "mint":
            self.assertIsNone(token)
            return copy.deepcopy(self.values[role])
        self.assertEqual(token, self.values[role]["token"])
        return {"revoked": True}

    def merge_once(self, token, number, head):
        self.assertEqual((token, number, head), ("merge-mock", 8, HEAD))
        self.assertTrue((self.directory / "pending.jsonl").is_file())
        self.assertTrue((self.directory / scheduler.HALT).is_file())
        self.fixture.did_merge = True
        return {"merged": True, "sha": MERGED}

    def child_run(self, command, *, env, **kwargs):
        self.assertEqual(set(env), {"SSL_CERT_FILE", "GH_TOKEN", "GH_PROTECTION_TOKEN", "GH_MERGE_TOKEN"})
        self.assertFalse(any("fake" in word or "merge-mock" in word for word in command))
        self.assertEqual(command[1:3], ["-I", "-B"])
        self.assertEqual(kwargs["timeout"], 180)
        # Actual immutable actuator CLI entry point; only transport mocked.
        stdout = io.StringIO()
        with patch.dict(os.environ, env, clear=True), patch.object(gate, "protection_client",
                 return_value=self.fixture.pg), redirect_stdout(stdout):
            code = act.run(command[4:])
        if code:
            raise subprocess.CalledProcessError(code, command)
        return subprocess.CompletedProcess(command, 0, stdout.getvalue().encode())

    def run_cli(self, execute=False):
        args = ["--broker", "/trusted/broker", "--ca-file", "/trusted/ca",
                "--state-dir", str(self.directory), "--bundle-sha256", self.pin,
                "--scheduler-sha256", self.scheduler_pin]
        if execute:
            args += ["--execute"]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = scheduler.run(args)
        self.assertNotIn("merge-mock", out.getvalue() + err.getvalue())
        self.assertNotIn("reader-fake", out.getvalue() + err.getvalue())
        return code, json.loads(out.getvalue()) if out.getvalue() else None

    def assert_no_write(self):
        self.assertNotIn(("mint", "merge"), self.events)
        self.child.assert_not_called()
        self.mutation.assert_not_called()

    def test_empty(self):
        self.rows.clear()
        self.assertEqual(self.run_cli(True), (0, {"state": "empty", "denied": 0}))
        self.assert_no_write()
        self.assertEqual(self.events, [("mint", "evidence"), ("mint", "protection"),
                                       ("revoke", "protection"), ("revoke", "evidence")])

    def test_default_real_preflight_no_mutation(self):
        code, answer = self.run_cli()
        self.assertEqual(code, 0)
        self.assertEqual(answer["state"], "read-only")
        self.assert_no_write()

    def test_success_real_child_gate_and_reverse_revocation(self):
        self.assertEqual(self.run_cli(True), (0, {"state": "confirmed", "pr": 8,
                                 "head": HEAD, "base": BASE, "merge_sha": MERGED}))
        self.child.assert_called_once()
        self.mutation.assert_called_once()
        self.assertTrue((self.directory / "confirmed-pr-8.jsonl").is_file())
        self.assertFalse((self.directory / scheduler.HALT).exists())
        self.assertEqual(self.events, [("mint", "evidence"), ("mint", "protection"),
             ("mint", "merge"), ("revoke", "merge"), ("revoke", "protection"), ("revoke", "evidence")])

    def test_skip_draft_wrong_repo_and_stale_base(self):
        self.rows[0]["draft"] = True
        wrong = copy.deepcopy(self.fixture.case.pr)
        wrong["number"] = 9
        wrong["head"]["repo"]["id"] = -1
        stale = copy.deepcopy(self.fixture.case.pr)
        stale["number"] = 10
        stale["base"]["sha"] = "f" * 40
        self.rows.extend([wrong, stale])
        self.assertEqual(self.run_cli(True), (0, {"state": "empty", "denied": 0}))
        self.assert_no_write()

    def test_unauthorized_and_stale_ci_skip(self):
        self.fixture.case.approvals.clear()
        self.assertEqual(self.run_cli(True), (0, {"state": "empty", "denied": 1}))
        self.assert_no_write()
        self.assertFalse((self.directory / scheduler.HALT).exists())

    def test_latest_ci_rerun_invalidates_review(self):
        self.fixture.case.runs[0]["run_attempt"] = 2
        self.assertEqual(self.run_cli(True), (0, {"state": "empty", "denied": 1}))
        self.assert_no_write()

    def test_failed_ci(self):
        self.fixture.case.runs[0]["conclusion"] = "failure"
        self.assertEqual(self.run_cli(True), (0, {"state": "empty", "denied": 1}))
        self.assert_no_write()

    def test_manual_never_mints(self):
        f = self.fixture
        f.case.approvals[0]["body"] = gate.MANUAL + gate.scope_hash(f.case.issue) + " HEAD=" + HEAD + " NO-DEPLOY"
        f.case.attestation["mode"] = "MANUAL"
        f.case.reviews[0]["body"] = gate.ATTEST + json.dumps(f.case.attestation)
        self.assertEqual(self.run_cli(True), (0, {"state": "empty", "denied": 1}))
        self.assert_no_write()

    def test_invalid_scheduler_owner_or_pin(self):
        self.authorization.clear()
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assert_no_write()
        self.assertFalse((self.directory / scheduler.HALT).exists())

    def test_unknown_api_stops_cycle(self):
        with patch.object(act, "snapshot", side_effect=RuntimeError("synthetic API failure")):
            self.assertEqual(self.run_cli(True)[0], 1)
        self.assert_no_write()
        self.assertFalse((self.directory / scheduler.HALT).exists())

    def test_permission_mismatch_revokes_issued_token(self):
        self.values["protection"]["permissions"]["contents"] = "write"
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assert_no_write()
        self.assertIn(("revoke", "protection"), self.events)
        self.assertIn(("revoke", "evidence"), self.events)

    def test_duplicate_installation_ids(self):
        self.values["merge"]["installation_id"] = self.values["evidence"]["installation_id"]
        self.assertEqual(self.run_cli(True)[0], 1)
        self.child.assert_not_called()
        self.assertIn(("revoke", "merge"), self.events)

    def test_foreign_installation_repo_set(self):
        self.values["evidence"]["repository_ids"].append(123)
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assert_no_write()
        self.assertIn(("revoke", "evidence"), self.events)

    def test_installation_wider_than_token(self):
        self.values["evidence"]["installation_permissions"]["contents"] = "write"
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assert_no_write()
        self.assertIn(("revoke", "evidence"), self.events)

    def test_installation_all_repositories(self):
        self.values["evidence"]["repository_selection"] = "all"
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assert_no_write()

    def test_expired_credential(self):
        self.values["protection"]["expires_at"] = datetime.now(timezone.utc).isoformat()
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assert_no_write()
        self.assertIn(("revoke", "protection"), self.events)

    def test_queue_full_no_truncation(self):
        self.rows *= scheduler.LIMIT
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assert_no_write()

    def test_skip_denied_oldest_and_at_most_one_pass(self):
        old = copy.deepcopy(self.rows[0])
        old["number"] = 4
        later = copy.deepcopy(self.rows[0])
        later["number"] = 9
        self.rows.extend([old, later])
        original = act.snapshot
        def snapshot(*args):
            if args[2] == 4:
                raise ValueError("missing, revoked or edited owner authorization")
            self.assertEqual(args[2], 8)
            return original(*args)
        with patch.object(act, "snapshot", side_effect=snapshot):
            self.assertEqual(self.run_cli(True)[0], 0)
        self.child.assert_called_once()
        self.assertEqual(self.events.count(("mint", "merge")), 1)

    def test_slow_cycle_reentry_no_credential_mint(self):
        # Represents a previous invocation still holding lock after any elapsed
        # interval (e.g. >5min publication contention); no wall-clock wait needed.
        with scheduler.scheduler_lock(self.directory):
            self.assertEqual(self.run_cli(True)[0], 1)
        self.assertEqual(self.events, [])

    def test_pending_after_restart_blocks_before_mint(self):
        (self.directory / "pending.jsonl").write_text("synthetic durable marker")
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assertEqual(self.run_cli(False)[0], 1)
        self.assertEqual(self.events, [])

    def test_interrupted_cycle_marker_blocks_after_restart(self):
        scheduler.begin_cycle(self.directory)
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assertEqual(self.run_cli(False)[0], 1)
        self.assertEqual(self.events, [])

    def test_unknown_child_failure_retains_marker_and_no_retry(self):
        self.child.side_effect = subprocess.TimeoutExpired("actuator", 180)
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assertTrue((self.directory / scheduler.HALT).is_file())
        self.assertEqual(self.run_cli(True)[0], 1)
        self.child.assert_called_once()
        self.assertEqual(self.events.count(("mint", "merge")), 1)
        self.assertIn(("revoke", "merge"), self.events)

    def test_revocation_failure_latches_and_other_tokens_revoke(self):
        def broker(operation, role, token=None):
            if operation == "revoke" and role == "merge":
                return {"revoked": False}
            return self.broker_call(operation, role, token)
        with patch.object(scheduler.Broker, "call", side_effect=broker):
            self.assertEqual(self.run_cli(True)[0], 1)
        self.assertTrue((self.directory / scheduler.HALT).is_file())
        self.assertIn(("revoke", "protection"), self.events)
        self.assertIn(("revoke", "evidence"), self.events)

    def test_closed_issue_skips_older_candidate(self):
        old = copy.deepcopy(self.rows[0])
        old["number"] = 4
        self.rows.append(old)
        original = act.snapshot
        def snapshot(*args):
            if args[2] == 4:
                # Exercise exact semantic denial from linked issue state.
                self.fixture.case.issue["state"] = "closed"
                try:
                    gate.evaluate(self.fixture.case.pr, self.fixture.case.issue,
                                  [], [], self.fixture.case.paths, BASE,
                                  self.fixture.case.compare, [], None, None)
                finally:
                    self.fixture.case.issue["state"] = "open"
            return original(*args)
        with patch.object(act, "snapshot", side_effect=snapshot):
            self.assertEqual(self.run_cli(True)[0], 0)
        self.mutation.assert_called_once()

    def test_read_only_revocation_failure_blocks_both_modes(self):
        def broker(operation, role, token=None):
            self.assertTrue((self.directory / scheduler.HALT).is_file())
            response = self.broker_call(operation, role, token)
            if operation == "revoke" and role == "protection":
                return {"revoked": False}
            return response
        with patch.object(scheduler.Broker, "call", side_effect=broker):
            self.assertEqual(self.run_cli(False)[0], 1)
        self.assertTrue((self.directory / scheduler.HALT).is_file())
        count = len(self.events)
        self.assertEqual(self.run_cli(False)[0], 1)
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assertEqual(len(self.events), count)
        self.assert_no_write()

    def test_read_only_unknown_mint_blocks_both_modes(self):
        def broker(operation, role, token=None):
            self.assertTrue((self.directory / scheduler.HALT).is_file())
            if operation == "mint" and role == "protection":
                raise scheduler.Uncertain("broker operation unconfirmed")
            return self.broker_call(operation, role, token)
        with patch.object(scheduler.Broker, "call", side_effect=broker):
            self.assertEqual(self.run_cli(False)[0], 1)
        self.assertIn(("revoke", "evidence"), self.events)
        self.assertTrue((self.directory / scheduler.HALT).is_file())
        count = len(self.events)
        self.assertEqual(self.run_cli(False)[0], 1)
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assertEqual(len(self.events), count)
        self.assert_no_write()

    def test_read_only_interrupt_preserves_marker_across_restart(self):
        with patch.object(scheduler.Broker, "call", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_cli(False)
        self.assertTrue((self.directory / scheduler.HALT).is_file())
        self.assertEqual(self.run_cli(False)[0], 1)
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assertEqual(self.events, [])

    def test_read_only_success_clears_only_cycle_marker(self):
        self.assertEqual(self.run_cli(False)[0], 0)
        self.assertFalse((self.directory / scheduler.HALT).exists())
        self.assert_no_write()

    def malformed_read_only_revocation(self, payload):
        def broker(operation, role, token=None):
            if operation == "revoke" and role == "protection":
                # Through the real broker parser, using a synthetic wire response.
                self.assertTrue((self.directory / scheduler.HALT).is_file())
                self.events.append((operation, role))
                with patch.object(scheduler.subprocess, "run", return_value=Mock(stdout=payload)):
                    return BROKER_CALL(scheduler.Broker(Path("/trusted/broker"), Path("/trusted/ca")),
                                       operation, role, token)
            return self.broker_call(operation, role, token)
        with patch.object(scheduler.Broker, "call", side_effect=broker):
            self.assertEqual(self.run_cli(False)[0], 1)
        self.assertIn(("revoke", "evidence"), self.events)
        self.assertTrue((self.directory / scheduler.HALT).is_file())
        count = len(self.events)
        self.assertEqual(self.run_cli(False)[0], 1)
        self.assertEqual(self.run_cli(True)[0], 1)
        self.assertEqual(len(self.events), count)
        self.assert_no_write()

    def test_read_only_numeric_integer_revocation_rejected(self):
        self.malformed_read_only_revocation(b'{"revoked":1}')

    def test_read_only_numeric_float_revocation_rejected(self):
        self.malformed_read_only_revocation(b'{"revoked":1.0}')

    def test_read_only_duplicate_revocation_key_rejected(self):
        self.malformed_read_only_revocation(b'{"revoked":false,"revoked":true}')

    def test_read_only_nonfinite_revocation_rejected(self):
        self.malformed_read_only_revocation(b'{"revoked":NaN}')

    def test_read_only_overflow_revocation_rejected(self):
        self.malformed_read_only_revocation(b'{"revoked":1e999}')

    def test_exact_numeric_installation_metadata_rejected_and_revoked(self):
        self.values["protection"]["installation_repository_ids"] = [float(gate.REPO_ID)]
        self.assertEqual(self.run_cli(False)[0], 1)
        self.assertIn(("revoke", "protection"), self.events)
        self.assertIn(("revoke", "evidence"), self.events)
        self.assertFalse((self.directory / scheduler.HALT).exists())
        self.assert_no_write()

    def test_known_token_invalid_metadata_still_revoked(self):
        del self.values["protection"]["expires_at"]
        self.assertEqual(self.run_cli(False)[0], 1)
        self.assertIn(("revoke", "protection"), self.events)
        self.assertIn(("revoke", "evidence"), self.events)
        self.assertFalse((self.directory / scheduler.HALT).exists())
        self.assert_no_write()

    def test_broker_wire_protocol_no_secret_arguments(self):
        broker = scheduler.Broker(Path("/trusted/broker"), Path("/trusted/ca"))
        with patch.object(scheduler.subprocess, "run", return_value=Mock(stdout=b'{"revoked":true}')) as run:
            self.assertEqual(BROKER_CALL(broker, "revoke", "merge", "synthetic-token"), {"revoked": True})
            args, kwargs = run.call_args
            self.assertEqual(args[0], ["/trusted/broker", "revoke", "merge"])
            self.assertEqual(json.loads(kwargs["input"]), {"token": "synthetic-token"})
            self.assertEqual(kwargs["env"], {"SSL_CERT_FILE": "/trusted/ca"})


if __name__ == "__main__":
    unittest.main()
