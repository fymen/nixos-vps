"""Trusted-main validation of merge attestations; never executes PR code."""
import hashlib
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

REPO = "fymen/nixos-vps"
REPO_ID = 1515000169
OWNER_ID = 15723862
REVIEW_APP_ID = 1144995
CI_WORKFLOW_ID = 471433934
CONTEXT = "agent-review"
APPROVE = "LIN APPROVE AUTO-MERGE "
REVOKE = "LIN REVOKE AUTO-MERGE"
ATTEST = "LIN-MERGE-GATE-V1 "
SHA = re.compile(r"^[0-9a-f]{40}$")


def scope_hash(issue):
    return hashlib.sha256(
        (issue["title"] + "\n" + (issue["body"] or "")).encode()
    ).hexdigest()


def latest(comments):
    return max(comments, key=lambda c: (c["created_at"], c["id"]), default=None)


def is_id(comment, key, expected):
    return (comment.get(key) or {}).get("id") == expected


def unchanged(comment):
    return comment and comment["created_at"] == comment["updated_at"]


def protected_path(name):
    # Bootstrap, policy, credentials and production/publishing changes are manual.
    return (name in {"AGENTS.md", "WORKFLOW.md", "flake.lock",
                     "scripts/merge_gate.py", "scripts/test_merge_gate.py",
                     "scripts/comin_accept.py", "scripts/inventory.py"}
            or name.startswith((".github/", "secret-input/", "hosts/", "system/"))
            or name == "flake.nix"
            or name.startswith(("packages/", "profiles/", "config/", "checks/", "inventory/"))
            or name.endswith((".age", ".pem", ".key")))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def evaluate(pr, issue, approvals, reviews, paths, main, compare, runs, jobs, check_runs):
    # Reject by default; the caller publishes success only after every check.
    number = issue["number"]
    head = pr["head"]["sha"]
    require(pr["state"] == "open" and not pr.get("merged"), "PR is not open")
    require(pr["head"]["repo"]["id"] == REPO_ID
            and pr["base"]["repo"]["id"] == REPO_ID
            and pr["base"]["ref"] == "main"
            and pr["head"]["ref"] == f"codex/{number}", "wrong repository or branch")
    require(SHA.fullmatch(head) and SHA.fullmatch(main) and
            pr["base"]["sha"] == main and
            compare["merge_base_commit"]["sha"] == main,
            "base moved; update branch and repeat CI/review")
    require(issue["state"] == "open" and "pull_request" not in issue,
            "linked issue is not open")
    require(paths and not any(protected_path(p) for p in paths),
            "protected or empty change; manual decision required")
    digest = scope_hash(issue)
    authority = latest(c for c in approvals
                       if is_id(c, "user", OWNER_ID)
                       and not c.get("performed_via_github_app")
                       and c["body"].startswith((APPROVE, REVOKE)))
    require(unchanged(authority) and
            authority["body"] == APPROVE + digest + " NO-DEPLOY",
            "missing, revoked, edited or stale explicit owner authorization")
    # Only a comment by the verified Connector app is an attestation.
    evidence = latest(c for c in reviews
                      if is_id(c, "performed_via_github_app", REVIEW_APP_ID)
                      and any(line.startswith(ATTEST) for line in c["body"].splitlines()))
    require(unchanged(evidence), "missing or edited trusted reviewer attestation")
    lines = [line[len(ATTEST):] for line in evidence["body"].splitlines()
             if line.startswith(ATTEST)]
    require(len(lines) == 1, "ambiguous reviewer attestation")
    attestation = json.loads(lines[0])
    require(isinstance(attestation, dict), "invalid attestation object")
    candidates = [r for r in runs
                  if r["workflow_id"] == CI_WORKFLOW_ID and r["event"] == "pull_request"
                  and r["head_sha"] == head]
    run = max(candidates, key=lambda r: (r["created_at"], r["id"]), default=None)
    require(run and run["status"] == "completed" and run["conclusion"] == "success"
            and any(p["number"] == pr["number"] and p["head"]["sha"] == head
                    and p["base"]["sha"] == main for p in run["pull_requests"]),
            "latest exact-head/base CI is not successful")
    require(attestation.get("scope_match") is True and attestation == {
        "repository_id": REPO_ID, "pr": pr["number"], "issue": number,
        "head": head, "base": main, "scope_sha256": digest,
        "approval_comment_id": authority["id"], "result": "PASS",
        "ci_run_id": run["id"], "ci_run_attempt": run["run_attempt"],
        "scope_match": True,
    } and evidence["created_at"] >= max(authority["created_at"], run["updated_at"]),
        "review is stale, rejected, or outside approved scope")
    run_jobs = jobs(run["id"])
    require(run_jobs and all(j["status"] == "completed" and j["conclusion"] == "success"
                             for j in run_jobs)
            and any(j["name"] == "public-inputs" and j["head_sha"] == head
                    for j in run_jobs),
            "CI jobs are missing, pending or unsuccessful")
    require(check_runs and all(c["status"] == "completed" and c["conclusion"] == "success"
                               for c in check_runs)
            and any(c["name"] == "public-inputs" and c["head_sha"] == head
                    and (c.get("app") or {}).get("id") == 15368 for c in check_runs),
            "latest check runs are missing, pending or unsuccessful")
    return "PASS: exact head, main, owner scope, independent review and CI"


class GitHub:
    def __init__(self, token):
        self.token = token

    def request(self, path, data=None):
        headers = {"Accept": "application/vnd.github+json",
                   "Content-Type": "application/json",
                   "User-Agent": "nixos-vps-merge-gate"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(
            "https://api.github.com/repos/" + REPO + path,
            data=None if data is None else json.dumps(data).encode(),
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            return json.load(response)

    def pages(self, path, key=None):
        output = []
        for page in range(1, 31):
            separator = "&" if "?" in path else "?"
            data = self.request(f"{path}{separator}per_page=100&page={page}")
            batch = data[key] if key else data
            output.extend(batch)
            if len(batch) < 100:
                return output
        raise ValueError("pagination limit: manual decision required")

    def main(self):
        return self.request("/git/ref/heads/main")["object"]["sha"]

    def verify(self, pr):
        branch = re.fullmatch(r"codex/([1-9][0-9]*)", pr["head"]["ref"])
        require(branch, "not a managed issue branch")
        issue = self.request("/issues/" + branch[1])
        n = pr["number"]
        head = pr["head"]["sha"]
        main = self.main()
        require(SHA.fullmatch(head) and SHA.fullmatch(main), "invalid commit")
        files = self.pages(f"/pulls/{n}/files")
        require(len(files) == pr["changed_files"], "incomplete changed-file listing")
        paths = [f["filename"] for f in files]
        paths += [f["previous_filename"] for f in files if f.get("previous_filename")]
        return evaluate(
            pr, issue, self.pages(f"/issues/{issue['number']}/comments"),
            self.pages(f"/issues/{n}/comments"), paths, main,
            self.request(f"/compare/{main}...{head}"),
            self.pages(f"/actions/workflows/{CI_WORKFLOW_ID}/runs"
                       f"?head_sha={head}&event=pull_request", "workflow_runs"),
            lambda run_id: self.pages(f"/actions/runs/{run_id}/jobs", "jobs"),
            self.pages(f"/commits/{head}/check-runs?filter=latest", "check_runs"),
        ), main

    def publish(self, number):
        pr = self.request(f"/pulls/{number}")
        if (pr["state"] != "open" or pr["head"].get("repo") is None
                or pr["head"]["repo"]["id"] != REPO_ID
                or pr["base"]["ref"] != "main"):
            return
        head = pr["head"]["sha"]
        require(SHA.fullmatch(head), "invalid commit")
        state = "failure"
        description = "Authorization, review or CI unavailable; no merge"
        try:
            description, verified_main = self.verify(pr)
            current = self.request(f"/pulls/{number}")
            require(current["state"] == "open" and current["head"]["sha"] == head
                    and current["base"]["sha"] == verified_main and
                    self.main() == verified_main, "PR or main changed")
            state = "success"
        except ValueError as error:
            description = str(error)
        except (KeyError, TypeError, OSError, RuntimeError):
            # Missing data or API error must never result in a green status.
            pass
        self.request(f"/statuses/{head}", {
            "state": state, "context": CONTEXT, "description": description[:140],
        })
        print(f"PR {number}: {state}: {description[:140]}")


def verify_rules(rules):
    require(any(r["type"] == "pull_request" for r in rules),
            "required pull requests not enforced")
    require(any(r["type"] == "non_fast_forward" for r in rules)
            and any(r["type"] == "deletion" for r in rules),
            "existing protection missing")
    require(any(r["type"] == "required_status_checks"
                and r["parameters"]["strict_required_status_checks_policy"]
                and all(any(c["context"] == name and c.get("integration_id") == 15368
                            for c in r["parameters"]["required_status_checks"])
                        for name in ("public-inputs", CONTEXT))
                for r in rules), "strict trusted required checks not enforced")


def verify_for_merge(number):
    """Read-only fresh verification for the separate Dot merge actuator."""
    gh = GitHub(os.environ.get("GH_TOKEN"))
    verify_rules(gh.request("/rules/branches/main"))
    pr = gh.request(f"/pulls/{number}")
    description, main = gh.verify(pr)
    head = pr["head"]["sha"]
    statuses = gh.pages(f"/commits/{head}/statuses")
    latest_status = next((s for s in statuses if s["context"] == CONTEXT), None)
    require(latest_status and latest_status["state"] == "success"
            and latest_status["creator"]["login"] == "github-actions[bot]",
            "trusted agent-review status has not succeeded")
    current = gh.request(f"/pulls/{number}")
    require(current["state"] == "open" and current["head"]["sha"] == head
            and current["base"]["sha"] == main and gh.main() == main
            and current["mergeable"] is True, "PR is not currently mergeable")
    print(json.dumps({"pr": number, "head": head, "base": main,
                      "draft": current["draft"], "result": description}))


def run():
    if os.environ.get("GITHUB_REPOSITORY") != REPO:
        raise ValueError("wrong repository")
    gh = GitHub(os.environ["GH_TOKEN"])
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    # PR events are scoped to one PR; issue/CI/main changes recompute all open
    # same-repository candidates, invalidating stale authorization or base.
    if "pull_request" in event:
        gh.publish(event["pull_request"]["number"])
    elif event.get("issue", {}).get("pull_request"):
        gh.publish(event["issue"]["number"])
    elif event.get("inputs", {}).get("pr"):
        gh.publish(int(event["inputs"]["pr"]))
    else:
        for pr in gh.pages("/pulls?state=open&base=main"):
            gh.publish(pr["number"])


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--verify":
        verify_for_merge(int(sys.argv[2]))
    elif len(sys.argv) == 1:
        run()
    else:
        raise SystemExit("usage: merge_gate.py [--verify PR]")
