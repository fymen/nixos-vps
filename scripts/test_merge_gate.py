"""Synthetic acceptance and denial fixtures; no network or repository writes."""
import copy
import json
import unittest
from unittest.mock import patch

import merge_gate as gate

HEAD = "a" * 40
BASE = "b" * 40
DATE = "2026-12-28T00:00:00Z"


class GateTests(unittest.TestCase):
    def setUp(self):
        self.pr = {"number": 8, "state": "open", "merged": False,
                   "head": {"sha": HEAD, "ref": "codex/7", "repo": {"id": gate.REPO_ID}},
                   "base": {"sha": BASE, "ref": "main", "repo": {"id": gate.REPO_ID}}}
        self.issue = {"number": 7, "state": "open", "title": "Test", "body": "Scope"}
        digest = gate.scope_hash(self.issue)
        self.approvals = [{"id": 1, "user": {"id": gate.OWNER_ID},
                           "performed_via_github_app": None,
                           "body": gate.APPROVE + digest + " NO-DEPLOY",
                           "created_at": DATE, "updated_at": DATE}]
        self.attestation = {"repository_id": gate.REPO_ID, "pr": 8, "issue": 7,
                            "head": HEAD, "base": BASE, "scope_sha256": digest,
                            "approval_comment_id": 1, "result": "PASS",
                            "scope_match": True, "mode": "AUTO", "ci_run_id": 2, "ci_run_attempt": 1}
        self.reviews = [{"id": 3, "performed_via_github_app": {"id": gate.REVIEW_APP_ID},
                         "body": gate.ATTEST + json.dumps(self.attestation),
                         "created_at": DATE, "updated_at": DATE}]
        self.paths = ["docs/example.org"]
        self.compare = {"merge_base_commit": {"sha": BASE}}
        self.runs = [{"id": 2, "workflow_id": gate.CI_WORKFLOW_ID, "event": "pull_request",
                      "head_sha": HEAD, "status": "completed", "conclusion": "success",
                      "created_at": DATE, "updated_at": DATE, "run_attempt": 1,
                      "pull_requests": [{"number": 8, "head": {"sha": HEAD},
                                         "base": {"sha": BASE}}]}]
        self.jobs = [{"name": "public-inputs", "head_sha": HEAD, "status": "completed",
                      "conclusion": "success", "run_attempt": 1, "app": {"id": 15368}}]

    def evaluate(self):
        return gate.evaluate(self.pr, self.issue, self.approvals, self.reviews,
                             self.paths, BASE, self.compare, self.runs,
                             lambda _run, _attempt: self.jobs, self.jobs)

    def deny(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            self.evaluate()

    def set_attestation(self, **updates):
        self.attestation.update(updates)
        self.reviews[0]["body"] = gate.ATTEST + json.dumps(self.attestation)

    def test_exact_current_evidence_passes(self):
        self.assertTrue(self.evaluate().startswith("PASS"))

    def test_missing_owner_authorization(self):
        self.approvals.clear()
        self.deny("authorization")

    def test_app_comment_is_not_owner_approval(self):
        self.approvals[0]["performed_via_github_app"] = {"id": gate.REVIEW_APP_ID}
        self.deny("authorization")

    def test_edited_or_revoked_authorization(self):
        self.approvals[0]["updated_at"] = "2026-12-28T01:00:00Z"
        self.deny("authorization")
        self.approvals[0]["updated_at"] = DATE
        self.approvals.append(dict(self.approvals[0], id=5, body=gate.REVOKE))
        self.deny("authorization")

    def test_issue_scope_changed(self):
        self.issue["body"] = "Different scope"
        self.deny("authorization")

    def test_untrusted_review_comment(self):
        self.reviews[0]["performed_via_github_app"] = None
        self.deny("attestation")

    def test_reviewer_scope_mismatch_or_changes_required(self):
        self.set_attestation(scope_match=False)
        self.deny("review")
        self.set_attestation(scope_match=True, result="CHANGES_REQUIRED")
        self.deny("review")

    def test_stale_head_or_base_in_attestation(self):
        self.set_attestation(head="c" * 40)
        self.deny("review")
        self.set_attestation(head=HEAD, base="c" * 40)
        self.deny("review")

    def test_base_moved_or_branch_not_up_to_date(self):
        self.pr["base"]["sha"] = "c" * 40
        self.deny("base moved")
        self.pr["base"]["sha"] = BASE
        self.compare["merge_base_commit"]["sha"] = "c" * 40
        self.deny("base moved")

    def test_latest_ci_pending_or_failed(self):
        self.runs[0]["status"] = "in_progress"
        self.deny("CI")
        self.runs[0]["status"] = "completed"
        self.runs[0]["conclusion"] = "failure"
        self.deny("CI")

    def test_ci_wrong_base_or_wrong_attempt(self):
        self.runs[0]["pull_requests"][0]["base"]["sha"] = "c" * 40
        self.deny("CI")
        self.runs[0]["pull_requests"][0]["base"]["sha"] = BASE
        self.runs[0]["run_attempt"] = 2
        self.deny("review")

    def test_newer_pending_run_blocks_previous_success(self):
        new = copy.deepcopy(self.runs[0])
        new.update(id=4, status="queued", conclusion=None)
        self.runs.append(new)
        self.deny("CI")

    def test_ci_job_failure_blocks(self):
        self.jobs[0]["conclusion"] = "failure"
        self.deny("CI jobs")

    def test_changed_fork_or_branch(self):
        self.pr["head"]["repo"]["id"] = 1
        self.deny("repository")
        self.pr["head"]["repo"]["id"] = gate.REPO_ID
        self.pr["head"]["ref"] = "codex/9"
        self.deny("branch")

    def test_protected_paths_manual(self):
        for path in [".github/workflows/checks.yml", "WORKFLOW.md", "hosts/vps/configuration.nix",
                     "inventory/hosts.json", "scripts/merge_gate.py", "secret-input/README.md",
                     "scripts/json.py", "scripts/hashlib.py", "scripts/urllib/__init__.py",
                     "docs/merge-gate.org", "docs/architecture.org", "docs/malicious.py"]:
            with self.subTest(path=path):
                self.paths = [path]
                self.deny("protected")

    def test_manual_head_bound_approval_for_protected_change(self):
        self.paths = ["scripts/json.py"]
        self.approvals[0]["body"] = gate.MANUAL + gate.scope_hash(self.issue) + " HEAD=" + HEAD + " NO-DEPLOY"
        self.set_attestation(mode="MANUAL")
        self.assertTrue(self.evaluate().startswith("PASS MANUAL:"))
        self.approvals[0]["body"] = gate.MANUAL + gate.scope_hash(self.issue) + " HEAD=" + "c" * 40 + " NO-DEPLOY"
        self.deny("authorization")

    def test_wrong_job_attempt_denied(self):
        self.jobs[0]["run_attempt"] = 2
        self.deny("CI jobs")

    def test_other_check_failure_blocks(self):
        original = self.jobs[:]
        with self.assertRaisesRegex(ValueError, "latest check runs"):
            gate.evaluate(self.pr, self.issue, self.approvals, self.reviews,
                          self.paths, BASE, self.compare, self.runs,
                          lambda _run, _attempt: original, [*original, {"status": "completed",
                                                           "conclusion": "failure"}])


class ProtectionTests(unittest.TestCase):
    def setUp(self):
        self.repo = {"id": gate.REPO_ID, "full_name": gate.REPO,
                     "owner": {"id": gate.OWNER_ID, "type": "User"},
                     "default_branch": "main"}
        self.protection = {
            "required_status_checks": {
                "strict": True, "contexts": ["public-inputs", "agent-review"],
                "checks": [{"context": "public-inputs", "app_id": 15368},
                           {"context": "agent-review", "app_id": 15368}]},
            "enforce_admins": {"enabled": True},
            "required_pull_request_reviews": {
                "required_approving_review_count": 0,
                "dismiss_stale_reviews": False, "require_code_owner_reviews": False,
                "require_last_push_approval": False},
            "allow_deletions": {"enabled": False}, "allow_force_pushes": {"enabled": False},
        }
        self.rules = [{"type": kind, "ruleset_source_type": "Repository",
                       "ruleset_source": gate.REPO, "ruleset_id": gate.LEGACY_RULESET_ID}
                      for kind in ("deletion", "non_fast_forward")]

    def fingerprint(self):
        return gate.classic_fingerprint(self.repo, self.protection, self.rules)

    def deny(self, reason):
        with self.assertRaisesRegex(ValueError, reason):
            self.fingerprint()

    def test_protected_personal_main_without_org_only_fields(self):
        self.assertEqual(len(self.fingerprint()), 64)
        self.protection["restrictions"] = None
        self.assertEqual(len(self.fingerprint()), 64)

    def test_wrong_owner_org_or_default_branch_denied(self):
        self.repo["owner"]["type"] = "Organization"
        self.deny("identity")
        self.repo["owner"]["type"] = "User"
        self.repo["owner"]["id"] = 0
        self.deny("identity")
        self.repo["owner"]["id"] = gate.OWNER_ID
        self.repo["default_branch"] = "not-main"
        self.deny("identity")

    def test_loose_or_untrusted_checks_are_denied(self):
        status = self.protection["required_status_checks"]
        status["strict"] = False
        self.deny("strict")
        status["strict"] = True
        status["checks"][0]["app_id"] = None
        self.deny("trusted app")
        status["checks"][0]["app_id"] = 15368
        status["checks"].append({"context": "public-inputs", "app_id": 15368})
        self.deny("checks")

    def test_missing_pull_request_protection_denied(self):
        del self.protection["required_pull_request_reviews"]
        self.deny("PR protection")

    def test_native_approval_is_not_required(self):
        reviews = self.protection["required_pull_request_reviews"]
        for invalid in (False, 1, None, "0"):
            with self.subTest(invalid=invalid):
                reviews["required_approving_review_count"] = invalid
                self.deny("no extra native approval")
        reviews["required_approving_review_count"] = 0
        reviews["require_last_push_approval"] = True
        self.deny("no extra native approval")

    def test_admin_bypass_or_unsafe_push_delete_denied(self):
        self.protection["enforce_admins"]["enabled"] = False
        self.deny("admin enforcement")
        self.protection["enforce_admins"]["enabled"] = True
        self.protection["allow_force_pushes"]["enabled"] = True
        self.deny("force-push")
        self.protection["allow_force_pushes"]["enabled"] = False
        del self.protection["allow_deletions"]
        self.deny("deletion")

    def test_pr_bypass_must_be_explicitly_empty_if_present(self):
        reviews = self.protection["required_pull_request_reviews"]
        for invalid in (None, {}, {"users": [], "teams": [], "apps": [{"id": 5}]},
                        {"users": [], "teams": [], "apps": [], "unknown": []}):
            with self.subTest(invalid=invalid):
                reviews["bypass_pull_request_allowances"] = invalid
                self.deny("bypass")
        reviews["bypass_pull_request_allowances"] = {"users": [], "teams": [], "apps": []}
        self.assertEqual(len(self.fingerprint()), 64)

    def test_original_ruleset_protections_must_be_retained(self):
        self.rules[0]["ruleset_id"] = 99999
        self.deny("existing ruleset")

    def test_fresh_protection_and_owner_activation_are_required(self):
        digest = self.fingerprint()
        owner = {"id": 1, "user": {"id": gate.OWNER_ID}, "performed_via_github_app": None,
                 "body": gate.PROTECTION_APPROVAL + digest, "created_at": DATE, "updated_at": DATE}
        for approvals in ([], [dict(owner, body="LIN RULESETS NO-BYPASS " + digest)],
                          [dict(owner, performed_via_github_app={"id": gate.REVIEW_APP_ID})],
                          [dict(owner, updated_at="2026-12-28T01:00:00Z")],
                          [owner, dict(owner, id=2, body=gate.PROTECTION_REVOKE)],
                          [owner, dict(owner, id=2, body=gate.LEGACY_REVOKE)]):
            with self.subTest(approvals=approvals):
                with self.assertRaisesRegex(ValueError, "attestation"):
                    gate.verify_protection_attestation(approvals, digest)
        gate.verify_protection_attestation([owner], digest)
        # Full returned policy matters even if each required constraint is valid.
        self.protection["required_linear_history"] = {"enabled": True}
        moved = self.fingerprint()
        self.assertNotEqual(digest, moved)
        with self.assertRaisesRegex(ValueError, "attestation"):
            gate.verify_protection_attestation([owner], moved)

    def test_missing_or_shared_protection_credential_denied(self):
        for env in ({}, {"GH_TOKEN": "fake", "GH_PROTECTION_TOKEN": "fake"}):
            with self.subTest(env=env), patch.dict(gate.os.environ, env, clear=True):
                with self.assertRaisesRegex(ValueError, "dedicated read-only"):
                    gate.protection_client()
        with patch.dict(gate.os.environ, {"GH_TOKEN": "fake", "GH_PROTECTION_TOKEN": "separate"}, clear=True):
            client = gate.protection_client()
            self.assertTrue(client.read_only)
            with self.assertRaisesRegex(ValueError, "read-only"):
                client.request("/statuses/" + HEAD, {"state": "success"})

    def test_live_protection_read_failure_blocks_activation(self):
        client = gate.GitHub("fake", read_only=True)
        with patch.object(client, "request", side_effect=OSError("401")):
            with self.assertRaises(OSError):
                gate.current_protection(client)

    def test_exact_classic_get_endpoints(self):
        client = gate.GitHub("fake", read_only=True)
        with patch.object(client, "request", side_effect=[self.repo, self.protection, self.rules]) as get:
            self.assertEqual(gate.current_protection(client), self.fingerprint())
            self.assertEqual([call.args for call in get.call_args_list],
                             [("",), ("/branches/main/protection",), ("/rules/branches/main",)])

    def test_verify_for_merge_requires_two_fresh_matching_protection_reads(self):
        pr = {"number": 8, "state": "open", "head": {"sha": HEAD},
              "base": {"sha": BASE}, "mergeable": True, "draft": True}
        g = gate.GitHub(None)
        with patch.object(g, "request", return_value=pr), \
             patch.object(g, "main", return_value=BASE), \
             patch.object(g, "pages", return_value=[{"context": gate.CONTEXT, "state": "success",
                                                    "creator": {"login": "github-actions[bot]"}}]), \
             patch.object(g, "verify", return_value=("PASS AUTO: evidence", BASE)), \
             patch.object(gate, "GitHub", return_value=g), \
             patch.object(gate, "protection_client", return_value=object()), \
             patch.object(gate, "verify_protection", side_effect=["old", "changed"]) as verify:
            with self.assertRaisesRegex(ValueError, "classic protection changed"):
                gate.verify_for_merge(8)
            self.assertEqual(verify.call_count, 2)
            verify.reset_mock(side_effect=True)
            verify.side_effect = ["old", "old"]
            with patch("builtins.print") as emit:
                gate.verify_for_merge(8)
            self.assertEqual(verify.call_count, 2)
            self.assertEqual(json.loads(emit.call_args.args[0])["head"], HEAD)


class PublishTests(unittest.TestCase):
    def test_revocation_during_evaluation_cannot_write_success(self):
        g = gate.GitHub(None)
        pr = {"number": 8, "state": "open", "head": {"sha": HEAD, "repo": {"id": gate.REPO_ID}},
              "base": {"ref": "main", "sha": BASE}}
        writes = []

        def request(path, data=None):
            if path.startswith("/statuses/"):
                writes.append(data["state"])
                return {}
            return pr

        with patch.object(g, "request", side_effect=request), patch.object(g, "main", return_value=BASE), \
             patch.object(g, "verify", side_effect=[("PASS AUTO: evidence", BASE), ValueError("revoked")]):
            g.publish(8)
        self.assertEqual(writes, ["pending", "failure"])
