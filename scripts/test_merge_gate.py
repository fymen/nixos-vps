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
        self.rules = [{"type": "pull_request"}, {"type": "deletion"},
                      {"type": "non_fast_forward"},
                      {"type": "required_status_checks", "parameters": {
                         "strict_required_status_checks_policy": True,
                         "required_status_checks": [
                             {"context": "agent-review", "integration_id": 15368},
                             {"context": "public-inputs", "integration_id": 15368}]}}]
        for rule in self.rules:
            rule.update(ruleset_source_type="Repository", ruleset_source=gate.REPO, ruleset_id=42)

    def test_protected_main(self):
        self.assertEqual(gate.verify_rules(self.rules), 42)

    def test_loose_or_untrusted_checks_are_denied(self):
        self.rules[-1]["parameters"]["strict_required_status_checks_policy"] = False
        with self.assertRaisesRegex(ValueError, "strict"):
            gate.verify_rules(self.rules)
        self.rules[-1]["parameters"]["strict_required_status_checks_policy"] = True
        self.rules[-1]["parameters"]["required_status_checks"][0]["integration_id"] = None
        with self.assertRaisesRegex(ValueError, "strict"):
            gate.verify_rules(self.rules)

    def test_missing_pull_request_protection_denied(self):
        with self.assertRaisesRegex(ValueError, "required PR"):
            gate.verify_rules(self.rules[1:])


    def test_rules_cannot_be_combined_from_different_sets(self):
        self.rules[0]["ruleset_id"] = 43
        with self.assertRaisesRegex(ValueError, "one ruleset"):
            gate.verify_rules(self.rules)

    def test_ruleset_revision_is_human_attested(self):
        detail = {"id": 42, "name": "strict", "target": "branch", "enforcement": "active",
                  "source_type": "Repository", "source": gate.REPO, "conditions": {},
                  "rules": self.rules, "created_at": DATE, "updated_at": DATE}
        digest = gate.ruleset_fingerprint(self.rules, {42: detail}, 42)
        with self.assertRaisesRegex(ValueError, "attestation"):
            gate.verify_ruleset_attestation([], digest)
        owner = {"id": 1, "user": {"id": gate.OWNER_ID}, "performed_via_github_app": None,
                 "body": gate.RULESET_APPROVAL + digest, "created_at": DATE, "updated_at": DATE}
        gate.verify_ruleset_attestation([owner], digest)
        detail["updated_at"] = "2026-12-28T01:00:00.123Z"
        moved = gate.ruleset_fingerprint(self.rules, {42: detail}, 42)
        self.assertNotEqual(digest, moved)
        with self.assertRaisesRegex(ValueError, "attestation"):
            gate.verify_ruleset_attestation([owner], moved)
        with self.assertRaisesRegex(ValueError, "attestation"):
            gate.verify_ruleset_attestation([dict(owner, performed_via_github_app={"id": gate.REVIEW_APP_ID})], digest)
        detail["bypass_actors"] = [{"actor_id": 1}]
        with self.assertRaisesRegex(ValueError, "bypass"):
            gate.ruleset_fingerprint(self.rules, {42: detail}, 42)
        del detail["bypass_actors"]
        del detail["updated_at"]
        with self.assertRaisesRegex(ValueError, "version"):
            gate.ruleset_fingerprint(self.rules, {42: detail}, 42)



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
