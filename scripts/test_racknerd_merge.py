"""One-shot actuator fixtures; all tokens, GitHub responses and writes are synthetic."""
import base64
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock, MagicMock

import racknerd_merge as actuator
import test_merge_gate as fixtures

gate = actuator.gate
HEAD, BASE = fixtures.HEAD, fixtures.BASE
MERGED = "c" * 40
DATE = fixtures.DATE


class ActuatorTests(unittest.TestCase):
    def setUp(self):
        self.case = fixtures.GateTests()
        self.case.setUp()
        self.case.pr.update(draft=False, mergeable=True, changed_files=1)
        self.protection = fixtures.ProtectionTests()
        self.protection.setUp()
        self.files = {p: p.encode() for p in actuator.FILES}
        self.pin = actuator.bundle_digest(self.files)
        self.owner = {"id": 4, "user": {"id": gate.OWNER_ID},
                      "performed_via_github_app": None, "created_at": DATE, "updated_at": DATE}
        self.activation = [dict(self.owner, body=actuator.ACTIVATE + self.pin + " NO-DEPLOY")]
        digest = gate.classic_fingerprint(self.protection.repo, self.protection.protection,
                                          self.protection.rules)
        self.protection_approval = [dict(self.owner, body=gate.PROTECTION_APPROVAL + digest)]
        self.statuses = [{"context": gate.CONTEXT, "state": "success",
                          "creator": {"login": "github-actions[bot]"},
                          "id": 12, "created_at": DATE}]
        self.gh = gate.GitHub("read-mock", read_only=True)
        self.pg = gate.GitHub("admin-read-mock", read_only=True)
        self.pg.request = Mock(side_effect=self.protect_get)
        self.gh.request = Mock(side_effect=self.read_get)
        self.gh.pages = Mock(side_effect=self.read_pages)
        self.merge = Mock(return_value={"merged": True, "sha": MERGED})
        self.did_merge = False
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.directory.chmod(0o700)

    def protect_get(self, path):
        return copy.deepcopy({"": self.protection.repo,
                              "/branches/main/protection": self.protection.protection,
                              "/rules/branches/main": self.protection.rules}[path])

    def read_get(self, path):
        if path.startswith("/contents/"):
            file, base = path[len("/contents/"):].split("?ref=")
            self.assertEqual(base, BASE)
            return {"path": file, "type": "file", "encoding": "base64",
                    "content": base64.b64encode(self.files[file]).decode()}
        if path == "/git/ref/heads/main":
            return {"object": {"sha": MERGED if self.did_merge else BASE}}
        if path == "/pulls/8":
            pr = copy.deepcopy(self.case.pr)
            if self.did_merge:
                pr.update(merged=True, state="closed", merge_commit_sha=MERGED)
            return pr
        if path == "/issues/7":
            return copy.deepcopy(self.case.issue)
        if path.startswith(f"/compare/{BASE}..."):
            return copy.deepcopy(self.case.compare)
        if path == f"/commits/{MERGED}":
            return {"sha": MERGED, "parents": [{"sha": BASE}, {"sha": HEAD}]}
        self.fail(f"unexpected read endpoint {path}")

    def read_pages(self, path, key=None):
        if path == "/issues/9/comments":
            return copy.deepcopy(self.activation)
        if path == "/issues/5/comments":
            return copy.deepcopy(self.protection_approval)
        if path == "/issues/7/comments":
            return copy.deepcopy(self.case.approvals)
        if path == "/issues/8/comments":
            return copy.deepcopy(self.case.reviews)
        if path == "/pulls/8/files":
            return [{"filename": p} for p in self.case.paths]
        if path.startswith("/actions/workflows/"):
            return copy.deepcopy(self.case.runs)
        if path == "/actions/runs/2/attempts/1/jobs":
            return copy.deepcopy(self.case.jobs)
        if path.endswith("/check-runs?filter=latest"):
            return copy.deepcopy(self.case.jobs)
        if path == f"/commits/{HEAD}/statuses":
            return copy.deepcopy(self.statuses)
        self.fail(f"unexpected read endpoint {path}")

    def proof(self, execute=True):
        return actuator.snapshot(self.gh, self.pg, 8, HEAD, BASE, self.pin, self.files, execute)

    def attempt(self):
        def mutation(token, number, head):
            self.assertEqual(token, "merge-mock")
            self.assertEqual((number, head), (8, HEAD))
            self.assertTrue((self.directory / "pending.jsonl").is_file())
            self.did_merge = True
            return self.merge(token, number, head)
        with patch.object(actuator, "merge_once", side_effect=mutation):
            return actuator.execute_once(self.gh, self.pg, "merge-mock", 8, HEAD,
                                         BASE, self.pin, self.files, self.directory)

    def deny(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            self.proof()

    def test_full_gate_snapshot_includes_exact_owner_review_ci_and_protection(self):
        result = self.proof()
        self.assertEqual(result["activation_comment_id"], 4)
        self.assertEqual(result["protection"]["approval_comment_id"], 4)
        self.assertEqual(result["evidence"]["attestation"], self.case.attestation)
        self.assertEqual(result["evidence"]["review_comment_id"], 3)
        self.assertEqual(result["status_id"], 12)

    def test_actual_merge_entry_point_read_only_default(self):
        # No activation or write token needed; all existing owner/CI checks still apply.
        self.activation.clear()
        args = ["--pr", "8", "--head", HEAD, "--base", BASE, "--bundle-sha256", self.pin]
        with patch.dict(os.environ, {"GH_TOKEN": "read-mock"}, clear=True), \
             patch.object(gate, "GitHub", return_value=self.gh), \
             patch.object(gate, "protection_client", return_value=self.pg), \
             patch.object(actuator, "bundle_files", return_value=self.files), \
             patch.object(actuator, "merge_once") as write, patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(actuator.run(args), 0)
            self.assertEqual(json.loads(out.getvalue())["state"], "read-only")
            write.assert_not_called()
            self.assertEqual(list(self.directory.iterdir()), [])

    def test_execute_requires_distinct_tokens_and_explicit_state_dir(self):
        args = ["--pr", "8", "--head", HEAD, "--base", BASE, "--bundle-sha256", self.pin, "--execute"]
        with patch.dict(os.environ, {"GH_TOKEN": "read-mock", "GH_MERGE_TOKEN": "read-mock"}, clear=True), \
             patch.object(gate, "GitHub", return_value=self.gh), \
             patch.object(gate, "protection_client", return_value=self.pg), \
             patch.object(actuator, "execute_once") as execute, patch("sys.stderr", new_callable=io.StringIO):
            self.assertEqual(actuator.run(args + ["--state-dir", str(self.directory)]), 1)
            execute.assert_not_called()

    def test_cli_execute_only_with_full_mocked_gate_and_durable_intent(self):
        args = ["--pr", "8", "--head", HEAD, "--base", BASE, "--bundle-sha256", self.pin,
                "--execute", "--state-dir", str(self.directory)]
        def mutation(*args):
            self.assertTrue((self.directory / "pending.jsonl").exists())
            self.did_merge = True
            return self.merge(*args)
        with patch.dict(os.environ, {"GH_TOKEN": "read-mock", "GH_MERGE_TOKEN": "merge-mock"}, clear=True), \
             patch.object(gate, "GitHub", return_value=self.gh), \
             patch.object(gate, "protection_client", return_value=self.pg), \
             patch.object(actuator, "bundle_files", return_value=self.files), \
             patch.object(actuator, "merge_once", side_effect=mutation), \
             patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(actuator.run(args), 0)
            self.assertEqual(json.loads(out.getvalue())["merge_sha"], MERGED)
        self.merge.assert_called_once()

    def test_manual_draft_only_gate_authorization_never_upgraded(self):
        self.case.approvals[0]["body"] = gate.MANUAL + gate.scope_hash(self.case.issue) + " HEAD=" + HEAD + " NO-DEPLOY"
        self.case.set_attestation(mode="MANUAL")
        self.deny("AUTO authorization")
        self.case.approvals[0]["body"] = "LIN APPROVE DRAFT PR ONLY"
        self.deny("authorization")

    def test_live_main_blob_mismatch_even_with_valid_installed_pin(self):
        actual = self.read_get
        def changed(path):
            row = actual(path)
            if path.startswith("/contents/"):
                row["content"] = base64.b64encode(b"not installed bytes").decode()
            return row
        self.gh.request.side_effect = changed
        self.deny("bundle has changed")

    def test_ready_never_inferred_from_draft_or_native_mergeability(self):
        self.case.pr["draft"] = True
        self.deny("ready")
        self.case.pr.update(draft=False, mergeable=None)
        self.deny("ready")

    def test_gate_scope_review_and_ci_negatives_through_real_adapter(self):
        self.case.issue["body"] = "outside scope"
        self.deny("authorization")
        self.case.issue["body"] = "Scope"
        self.case.runs[0]["conclusion"] = "failure"
        self.deny("CI")
        self.case.runs[0].update(conclusion="success", run_attempt=2)
        self.deny("review")
        self.case.runs[0]["run_attempt"] = 1
        self.case.paths = ["scripts/merge_gate.py"]
        self.deny("protected")
        self.case.paths = ["docs/example.org"]
        self.case.pr["head"]["sha"] = "d" * 40
        self.deny("CI")

    def test_protection_and_activation_revoke(self):
        self.activation.append(dict(self.owner, id=20, body=actuator.DISABLE))
        self.deny("authorization")
        self.activation.pop()
        self.protection_approval.clear()
        self.deny("attestation")

    def test_app_or_edited_activation_does_not_count(self):
        self.activation[0]["performed_via_github_app"] = {"id": gate.REVIEW_APP_ID}
        self.deny("authorization")
        self.activation[0]["performed_via_github_app"] = None
        self.activation[0]["updated_at"] = "later"
        self.deny("authorization")

    def test_stale_trusted_status_denied(self):
        self.statuses[0]["created_at"] = "2026-01-01T00:00:00Z"
        self.deny("stale")

    def test_changed_main_or_bundle_denied(self):
        self.did_merge = True
        self.deny("main moved")
        self.did_merge = False
        self.files[actuator.FILES[0]] = b"different"
        self.deny("bundle differs")

    def test_changed_evidence_between_complete_reads_precludes_write(self):
        real = actuator.snapshot
        count = 0
        def changed(*args, **kwargs):
            nonlocal count
            count += 1
            if count == 2:
                self.statuses[0]["id"] = 13
            return real(*args, **kwargs)
        with patch.object(actuator, "snapshot", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "evidence changed"):
                self.attempt()
        self.merge.assert_not_called()
        self.assertFalse((self.directory / "pending.jsonl").exists())

    def test_confirmed_merge_exact_parent_and_readback_then_idempotent_stop(self):
        result = self.attempt()
        self.assertEqual(result["merge_sha"], MERGED)
        self.assertFalse((self.directory / "pending.jsonl").exists())
        records = (self.directory / "confirmed-pr-8.jsonl").read_text().splitlines()
        self.assertEqual(json.loads(records[1]), {"state": "confirmed", "merge_sha": MERGED})
        with self.assertRaisesRegex(ValueError, "confirmed attempt"):
            self.attempt()
        self.merge.assert_called_once()

    def test_timeout_leaves_pending_and_no_retry_even_for_another_process(self):
        self.merge.side_effect = TimeoutError("synthetic ambiguous")
        with self.assertRaises(TimeoutError):
            self.attempt()
        self.assertTrue((self.directory / "pending.jsonl").exists())
        with self.assertRaisesRegex(ValueError, "unresolved attempt"):
            self.attempt()
        self.merge.assert_called_once()

    def test_bad_merge_result_preserves_pending(self):
        self.merge.return_value = {"merged": False}
        with self.assertRaisesRegex(ValueError, "not confirmed"):
            self.attempt()
        self.assertTrue((self.directory / "pending.jsonl").exists())
        self.merge.assert_called_once()

    def test_mismatched_readback_preserves_pending(self):
        with patch.object(actuator, "confirm_merge", side_effect=ValueError("readback mismatch")):
            with self.assertRaisesRegex(ValueError, "readback mismatch"):
                self.attempt()
        self.assertTrue((self.directory / "pending.jsonl").exists())
        self.merge.assert_called_once()

    def test_concurrent_lock_or_preexisting_marker_refuses_write(self):
        with actuator.exclusive_state(self.directory):
            with self.assertRaises(BlockingIOError):
                self.attempt()
        self.merge.assert_not_called()
        (self.directory / "pending.jsonl").write_text("incomplete prior intent")
        with self.assertRaisesRegex(ValueError, "unresolved attempt"):
            self.attempt()
        self.merge.assert_not_called()

    def test_api_read_error_before_intent_does_not_write(self):
        self.pg.request.side_effect = OSError("GET failed")
        with self.assertRaises(OSError):
            self.attempt()
        self.merge.assert_not_called()
        self.assertFalse((self.directory / "pending.jsonl").exists())

    def test_merge_http_call_is_one_put_to_exact_repo_pr_head(self):
        response = Mock()
        response.read.return_value = b'{"merged":true,"sha":"' + MERGED.encode() + b'"}'
        connection = MagicMock()
        connection.open.return_value.__enter__.return_value = response
        with patch.object(actuator.urllib.request, "build_opener", return_value=connection):
            result = actuator.merge_once("synthetic", 8, HEAD)
        req = connection.open.call_args.args[0]
        self.assertEqual(req.get_method(), "PUT")
        self.assertEqual(req.full_url, "https://api.github.com/repos/fymen/nixos-vps/pulls/8/merge")
        self.assertEqual(json.loads(req.data), {"sha": HEAD, "merge_method": "merge"})
        self.assertEqual(result["sha"], MERGED)
        connection.open.assert_called_once()
