"""One-shot outbound actuator candidate; no service, scheduler or automatic retry."""
import argparse
import base64
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import urllib.request
from contextlib import contextmanager

# Run only an externally reviewed, immutable bundle. Never import candidate code,
# and do not add the working directory to sys.path (use python3 -I -B).
ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("trusted_vps_gate", ROOT / "merge_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

FILES = ("scripts/merge_gate.py", "scripts/racknerd_merge.py")
ACTIVATION_ISSUE = 9
ACTIVATE = "LIN ENABLE RACKNERD MERGE "
DISABLE = "LIN REVOKE RACKNERD MERGE"
DIGEST = re.compile(r"^[0-9a-f]{64}$")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def bundle_files():
    return {path: (ROOT / Path(path).name).read_bytes() for path in FILES}


def bundle_digest(files):
    return hashlib.sha256(canonical({p: hashlib.sha256(b).hexdigest()
                                    for p, b in files.items()})).hexdigest()


def owner_activation(gh, digest):
    comments = gh.pages(f"/issues/{ACTIVATION_ISSUE}/comments")
    owner = gate.latest(c for c in comments
                        if gate.is_id(c, "user", gate.OWNER_ID)
                        and not c.get("performed_via_github_app")
                        and c["body"].startswith((ACTIVATE, DISABLE)))
    gate.require(gate.unchanged(owner) and owner["body"] == ACTIVATE + digest + " NO-DEPLOY",
                 "missing, edited, revoked or wrong installed-bundle authorization")
    return owner["id"]


def verify_bundle(gh, base, pinned, files):
    gate.require(set(files) == set(FILES) and bundle_digest(files) == pinned,
                 "installed reviewed bundle differs from operator pin")
    gate.require(gh.main() == base, "main moved")
    # Compare the immutable, live-main commit's bytes to the installed bundle.
    # GET only; never check out, import, or execute anything obtained from GitHub.
    for path in FILES:
        row = gh.request(f"/contents/{path}?ref={base}")
        gate.require(row.get("path") == path and row.get("type") == "file"
                     and row.get("encoding") == "base64"
                     and type(row.get("content")) is str,
                     "trusted main file unavailable")
        body = base64.b64decode("".join(row["content"].splitlines()), validate=True)
        gate.require(body == files[path], "live main gate bundle has changed")


def snapshot(gh, protection_gh, number, head, base, pinned, files, execute):
    verify_bundle(gh, base, pinned, files)
    activation = owner_activation(gh, pinned) if execute else None
    protection = gate.verify_protection(gh, protection_gh, with_evidence=True)
    pr = gh.request(f"/pulls/{number}")
    gate.require(pr.get("number") == number and pr.get("state") == "open"
                 and pr.get("merged") is False and pr.get("draft") is False
                 and pr.get("mergeable") is True,
                 "PR is not a ready, open, mergeable candidate")
    proof, live_main = gh.verify(pr, with_evidence=True)
    gate.require(proof["result"].startswith("PASS AUTO:")
                 and pr["head"]["sha"] == head and pr["base"]["sha"] == base
                 and live_main == base
                 and proof["attestation"]["pr"] == number
                 and proof["attestation"]["head"] == head
                 and proof["attestation"]["base"] == base,
                 "current exact AUTO authorization/evidence required")
    # Existing verifier checks Actions native check App ID; the status must
    # also be last for this head, successful and not older than its evidence.
    statuses = gh.pages(f"/commits/{head}/statuses")
    status = next((x for x in statuses if x["context"] == gate.CONTEXT), None)
    gate.require(status and status["state"] == "success"
                 and status["creator"]["login"] == "github-actions[bot]"
                 and type(status["id"]) is int and status["id"] > 0
                 and status["created_at"] >= max(proof["review_created_at"],
                                                  proof["approval_created_at"],
                                                  proof["ci_updated_at"]),
                 "trusted gate status is absent, stale or unsuccessful")
    current = gh.request(f"/pulls/{number}")
    gate.require(current.get("number") == number and current.get("state") == "open"
                 and current.get("merged") is False and current.get("draft") is False
                 and current.get("mergeable") is True
                 and all(current[side]["sha"] == pr[side]["sha"]
                         and current[side]["ref"] == pr[side]["ref"]
                         and current[side]["repo"]["id"] == pr[side]["repo"]["id"]
                         for side in ("head", "base"))
                 and current["changed_files"] == pr["changed_files"]
                 and gh.main() == base, "PR or main changed during verification")
    return {"bundle_sha256": pinned, "activation_comment_id": activation,
            "protection": protection, "pr": number, "head": head, "base": base,
            "evidence": proof, "status_id": status["id"],
            "status_created_at": status["created_at"]}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def merge_once(token, number, head):
    """Exactly one synchronous, head-bound PUT, no redirects or retry."""
    gate.require(type(number) is int and number > 0 and gate.SHA.fullmatch(head),
                 "invalid merge target")
    request = urllib.request.Request(
        f"https://api.github.com/repos/{gate.REPO}/pulls/{number}/merge",
        data=canonical({"sha": head, "merge_method": "merge"}), method="PUT",
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                 "Content-Type": "application/json", "User-Agent": "nixos-vps-racknerd-merge",
                 "Cache-Control": "no-cache"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
        return json.load(response)


def confirm_merge(gh, number, head, base, result):
    sha = result.get("sha")
    gate.require(result.get("merged") is True and isinstance(sha, str)
                 and gate.SHA.fullmatch(sha), "merge result not confirmed")
    pr = gh.request(f"/pulls/{number}")
    commit = gh.request(f"/commits/{sha}")
    gate.require(pr.get("number") == number and pr.get("merged") is True
                 and pr.get("state") == "closed" and pr.get("merge_commit_sha") == sha
                 and pr["head"]["sha"] == head and pr["head"]["repo"]["id"] == gate.REPO_ID
                 and pr["base"]["repo"]["id"] == gate.REPO_ID and pr["base"]["ref"] == "main"
                 and commit["sha"] == sha
                 and [p["sha"] for p in commit["parents"]] == [base, head]
                 and gh.main() == sha, "merge readback or exact parent mismatch")
    return sha


@contextmanager
def exclusive_state(directory):
    # Existing, owner-controlled private directory; no automatic creation.
    gate.require(directory.is_absolute(), "absolute state directory required")
    info = directory.stat(follow_symlinks=False)
    gate.require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                 and info.st_mode & 0o077 == 0, "private owner-controlled state directory required")
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        actual = os.fstat(dfd)
        gate.require((actual.st_dev, actual.st_ino) == (info.st_dev, info.st_ino),
                     "state directory changed")
        lock = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        try:
            meta = os.fstat(lock)
            gate.require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
                         and meta.st_mode & 0o077 == 0, "unsafe state lock")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield dfd
        finally:
            os.close(lock)
    finally:
        os.close(dfd)


def exists(dfd, name):
    try:
        os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def execute_once(gh, protection_gh, token, number, head, base, pinned, files, directory):
    with exclusive_state(directory) as dfd:
        pending = "pending.jsonl"
        confirmed = f"confirmed-pr-{number}.jsonl"
        gate.require(not exists(dfd, pending),
                     "an unresolved attempt exists; operator reconciliation required")
        gate.require(not exists(dfd, confirmed), "PR already has a confirmed attempt")
        first = snapshot(gh, protection_gh, number, head, base, pinned, files, True)
        second = snapshot(gh, protection_gh, number, head, base, pinned, files, True)
        gate.require(first == second, "gate evidence changed")
        # Durable intent BEFORE the only remote mutation. Never clear it on
        # errors, timeout, rejected write, signal, process crash, or uncertainty.
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=dfd)
        with os.fdopen(fd, "wb") as journal:
            journal.write(canonical({"state": "attempt", "proof": second}) + b"\n")
            journal.flush()
            os.fsync(journal.fileno())
            os.fsync(dfd)
            result = merge_once(token, number, head)
            sha = confirm_merge(gh, number, head, base, result)
            journal.write(canonical({"state": "confirmed", "merge_sha": sha}) + b"\n")
            journal.flush()
            os.fsync(journal.fileno())
        os.rename(pending, confirmed, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
        return {"state": "confirmed", "pr": number, "head": head, "base": base,
                "merge_sha": sha}


def run(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr", required=True, type=int)
    parser.add_argument("--head", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--bundle-sha256", required=True)
    parser.add_argument("--execute", action="store_true",
                        help="disabled by default; requires separate owner activation and journal")
    parser.add_argument("--state-dir", type=Path)
    args = parser.parse_args(argv)
    try:
        gate.require(args.pr > 0 and gate.SHA.fullmatch(args.head) and gate.SHA.fullmatch(args.base)
                     and DIGEST.fullmatch(args.bundle_sha256), "exact PR, head, base and pin required")
        read_token = os.environ.get("GH_TOKEN")
        gate.require(read_token, "dedicated evidence reader required")
        gh = gate.GitHub(read_token, read_only=True)
        protection_gh = gate.protection_client()
        files = bundle_files()
        values = (args.pr, args.head, args.base, args.bundle_sha256, files)
        if not args.execute:
            first = snapshot(gh, protection_gh, *values, False)
            second = snapshot(gh, protection_gh, *values, False)
            gate.require(first == second, "gate evidence changed")
            print(json.dumps({"state": "read-only", "proof": second}, sort_keys=True))
            return 0
        token = os.environ.get("GH_MERGE_TOKEN")
        gate.require(token and token not in (read_token, protection_gh.token)
                     and args.state_dir is not None,
                     "separate merge-only credential and explicit journal required")
        print(json.dumps(execute_once(gh, protection_gh, token, *values, args.state_dir),
                         sort_keys=True))
        return 0
    except Exception:
        # No remote exception body/credentials are logged. Once an attempt
        # marker exists there can be no retry until explicit reconciliation.
        print("BLOCKED: validation or operation failed; inspect trusted read-only evidence. "
              "If an attempt marker exists, reconcile manually; never retry automatically.",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(run())
