"""Trusted-main validation of merge attestations; never executes PR code."""
import hashlib
import json
import os
import re
import sys
import urllib.request

REPO = "fymen/nixos-vps"
REPO_ID = 1515000169
OWNER_ID = 15723862
REVIEW_APP_ID = 1144995
CI_WORKFLOW_ID = 471433934
CONTEXT = "agent-review"
APPROVE = "LIN APPROVE AUTO-MERGE "
MANUAL = "LIN APPROVE MANUAL-MERGE "
REVOKE = "LIN REVOKE MERGE"
ATTEST = "LIN-MERGE-GATE-V1 "
PROTECTION_APPROVAL = "LIN CLASSIC NO-BYPASS "
PROTECTION_REVOKE = "LIN REVOKE CLASSIC"
LEGACY_REVOKE = "LIN REVOKE RULESETS"
LEGACY_RULESET_ID = 30700666
CHECK_APP_ID = 15368
BOOTSTRAP_ISSUE = 5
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
    # Start with non-executable prose only; every unknown or policy path is manual.
    return not (name == "README.org" or
                (re.fullmatch(r"docs/[A-Za-z0-9_-]+\.(org|md)", name)
                 and name not in {"docs/merge-gate.org", "docs/architecture.org"}))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def evaluate(pr, issue, approvals, reviews, paths, main, compare, runs, jobs, check_runs, *, with_evidence=False):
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
    require(paths, "empty change; manual decision required")
    digest = scope_hash(issue)
    authority = latest(c for c in approvals
                       if is_id(c, "user", OWNER_ID)
                       and not c.get("performed_via_github_app")
                       and c["body"].startswith((APPROVE, MANUAL, REVOKE, "LIN REVOKE AUTO-MERGE")))
    require(unchanged(authority), "missing, revoked or edited owner authorization")
    if authority["body"] == APPROVE + digest + " NO-DEPLOY":
        mode = "AUTO"
        require(not any(protected_path(p) for p in paths),
                "protected change; explicit manual authorization required")
    else:
        require(authority["body"] == MANUAL + digest + " HEAD=" + head + " NO-DEPLOY",
                "missing, revoked, edited or stale explicit owner authorization")
        mode = "MANUAL"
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
        "scope_match": True, "mode": mode,
    } and evidence["created_at"] >= max(authority["created_at"], run["updated_at"]),
        "review is stale, rejected, or outside approved scope")
    run_jobs = jobs(run["id"], run["run_attempt"])
    require(run_jobs and all(j["status"] == "completed" and j["conclusion"] == "success"
                             and j.get("run_attempt") == run["run_attempt"]
                             and j["head_sha"] == head for j in run_jobs)
            and any(j["name"] == "public-inputs" and j["head_sha"] == head
                    for j in run_jobs),
            "CI jobs are missing, pending or unsuccessful")
    require(check_runs and all(c["status"] == "completed" and c["conclusion"] == "success"
                               for c in check_runs)
            and any(c["name"] == "public-inputs" and c["head_sha"] == head
                    and (c.get("app") or {}).get("id") == 15368 for c in check_runs),
            "latest check runs are missing, pending or unsuccessful")
    description = f"PASS {mode}: exact head, main, owner scope, independent review and CI"
    if with_evidence:
        return {"result": description, "attestation": attestation,
                "review_comment_id": evidence["id"],
                "review_created_at": evidence["created_at"],
                "approval_created_at": authority["created_at"],
                "ci_updated_at": run["updated_at"], "files": sorted(paths)}
    return description


class GitHub:
    def __init__(self, token, *, read_only=False):
        self.token = token
        self.read_only = read_only

    def request(self, path, data=None):
        require(not self.read_only or data is None, "protection client is read-only")
        headers = {"Accept": "application/vnd.github+json",
                   "Content-Type": "application/json",
                   "User-Agent": "nixos-vps-merge-gate",
                   "Cache-Control": "no-cache", "Pragma": "no-cache"}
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

    def verify(self, pr, *, with_evidence=False):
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
            lambda run_id, attempt: self.pages(f"/actions/runs/{run_id}/attempts/{attempt}/jobs", "jobs"),
            self.pages(f"/commits/{head}/check-runs?filter=latest", "check_runs"),
            with_evidence=with_evidence,
        ), main

    def publish(self, number):
        pr = self.request(f"/pulls/{number}")
        if (pr["state"] != "open" or pr["head"].get("repo") is None
                or pr["head"]["repo"]["id"] != REPO_ID
                or pr["base"]["ref"] != "main"):
            return
        head = pr["head"]["sha"]
        require(SHA.fullmatch(head), "invalid commit")
        self.request(f"/statuses/{head}", {"state": "pending", "context": CONTEXT,
                                             "description": "Rechecking current gate evidence"})
        state = "failure"
        description = "Authorization, review or CI unavailable; no merge"
        try:
            description, verified_main = self.verify(pr)
            current = self.request(f"/pulls/{number}")
            require(current["state"] == "open" and current["head"]["sha"] == head
                    and current["base"]["sha"] == verified_main and
                    self.main() == verified_main, "PR or main changed")
            require(self.verify(current) == (description, verified_main),
                    "authorization, review or CI changed during verification")
            last = self.request(f"/pulls/{number}")
            require(last["state"] == "open" and last["head"]["sha"] == head
                    and last["base"]["sha"] == verified_main and self.main() == verified_main,
                    "PR or main changed during verification")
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


def classic_fingerprint(repo, protection, rules):
    """Validate the exact known personal repository's classic protection.

    The classic policy independently enforces all required checks, a PR,
    and admin enforcement. The existing ruleset is an additional protection,
    never evidence that classic bypass is absent.
    """
    require(repo.get("id") == REPO_ID and repo.get("full_name") == REPO
            and repo.get("owner", {}).get("id") == OWNER_ID
            and repo.get("owner", {}).get("type") == "User"
            and repo.get("default_branch") == "main",
            "wrong personal repository identity")
    status = protection.get("required_status_checks") or {}
    expected = {"public-inputs", CONTEXT}
    checks = status.get("checks")
    require(status.get("strict") is True and isinstance(checks, list)
            and len(checks) == len(expected)
            and {c.get("context") for c in checks} == expected
            and all(c.get("app_id") == CHECK_APP_ID for c in checks)
            and isinstance(status.get("contexts"), list)
            and len(status["contexts"]) == len(expected)
            and set(status["contexts"]) == expected,
            "classic strict required checks or trusted app mismatch")
    require((protection.get("enforce_admins") or {}).get("enabled") is True,
            "classic admin enforcement required")
    reviews = protection.get("required_pull_request_reviews")
    require(isinstance(reviews, dict)
            and type(reviews.get("required_approving_review_count")) is int
            and reviews["required_approving_review_count"] == 0
            and all(reviews.get(k) is False for k in
                    ("dismiss_stale_reviews", "require_code_owner_reviews", "require_last_push_approval")),
            "classic PR protection required; no extra native approval")
    # GitHub only permits PR bypass allowances on organization-owned repos.
    # The probed personal repository omits this field. If ever returned,
    # reject nonempty, malformed, incomplete or unknown allowance data.
    if "bypass_pull_request_allowances" in reviews:
        bypass = reviews["bypass_pull_request_allowances"]
        require(isinstance(bypass, dict)
                and all(bypass.get(k) == [] for k in ("users", "teams", "apps"))
                and not (set(bypass) - {"users", "teams", "apps", "users_url", "teams_url", "apps_url", "url"}),
                "classic PR bypass allowances are not empty")
    # Push restrictions are organization-only; omission/null in this personal
    # repo does not confer bypass of PR or admin enforcement.
    require(protection.get("restrictions") is None, "classic push restrictions unexpected")
    require(all((protection.get(k) or {}).get("enabled") is False
                for k in ("allow_deletions", "allow_force_pushes")),
            "classic deletion or force-push allowed or unavailable")
    # Preserve the already-active old ruleset on main. Its publicly observable
    # rule list is not used as a proof of bypass=[]; classic enforcement is.
    require(isinstance(rules, list), "applicable rules unavailable")
    retained = {r.get("type") for r in rules
                if r.get("ruleset_id") == LEGACY_RULESET_ID
                and r.get("ruleset_source_type") == "Repository"
                and r.get("ruleset_source") == REPO}
    require({"deletion", "non_fast_forward"} <= retained,
            "existing ruleset protections are not retained")
    snapshot = {"repository_id": REPO_ID, "owner_id": OWNER_ID,
                "branch": "main", "classic_protection": protection,
                "applicable_rules": sorted(rules, key=lambda r: json.dumps(r, sort_keys=True))}
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def verify_protection_attestation(comments, digest):
    owner = latest(c for c in comments
                   if is_id(c, "user", OWNER_ID)
                   and not c.get("performed_via_github_app")
                   and c["body"].startswith((PROTECTION_APPROVAL, PROTECTION_REVOKE, LEGACY_REVOKE)))
    require(unchanged(owner) and owner["body"] == PROTECTION_APPROVAL + digest,
            "missing, revoked, edited or changed classic protection attestation")
    return owner["id"]


def protection_client():
    token = os.environ.get("GH_PROTECTION_TOKEN")
    require(token and token != os.environ.get("GH_TOKEN"),
            "dedicated read-only protection credential required")
    return GitHub(token, read_only=True)


def current_protection(gh):
    return classic_fingerprint(gh.request(""),
                               gh.request("/branches/main/protection"),
                               gh.request("/rules/branches/main"))


def verify_protection(gh, protection_gh, *, with_evidence=False):
    digest = current_protection(protection_gh)
    owner_id = verify_protection_attestation(gh.pages(f"/issues/{BOOTSTRAP_ISSUE}/comments"), digest)
    return {"digest": digest, "approval_comment_id": owner_id} if with_evidence else digest


def describe_protection():
    digest = current_protection(protection_client())
    print(json.dumps({"classic_main_sha256": digest,
                      "legacy_ruleset_id": LEGACY_RULESET_ID}))


def verify_for_merge(number):
    """Read-only fresh verification for the separate Dot merge actuator."""
    gh = GitHub(os.environ.get("GH_TOKEN"), read_only=True)
    protection_gh = protection_client()
    protection = verify_protection(gh, protection_gh)
    pr = gh.request(f"/pulls/{number}")
    description, main = gh.verify(pr)
    require(description.startswith("PASS AUTO:"), "manual approval cannot authorize automatic merge")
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
    require(gh.verify(current) == (description, main), "gate evidence changed")
    require(verify_protection(gh, protection_gh) == protection, "classic protection changed")
    print(json.dumps({"pr": number, "head": head, "base": main,
                      "draft": current["draft"], "result": description}))


def run():
    if os.environ.get("GITHUB_REPOSITORY") != REPO:
        raise ValueError("wrong repository")
    gh = GitHub(os.environ["GH_TOKEN"])
    # Every event recomputes all open candidates. Concurrency may coalesce
    # pending events but the next run observes the complete latest state.
    for pr in gh.pages("/pulls?state=open&base=main"):
        gh.publish(pr["number"])



if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--verify":
        verify_for_merge(int(sys.argv[2]))
    elif sys.argv[1:] == ["--protection-digest"]:
        describe_protection()
    elif len(sys.argv) == 1:
        run()
    else:
        raise SystemExit("usage: merge_gate.py [--verify PR | --protection-digest]")
