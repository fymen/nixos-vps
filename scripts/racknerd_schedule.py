"""Bounded one-shot scheduler candidate; externally pinned and disabled by default."""
import argparse
import base64
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone, timedelta
import fcntl
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import ssl
import subprocess
import sys
import urllib.request

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("trusted_actuator", ROOT / "racknerd_merge.py")
act = importlib.util.module_from_spec(spec)
spec.loader.exec_module(act)
gate = act.gate

SCHEDULER_ISSUE = 12
SCHEDULER_PATH = "scripts/racknerd_schedule.py"
ENABLE = "LIN ENABLE RACKNERD SCHEDULER "
REVOKE = "LIN REVOKE RACKNERD SCHEDULER"
LIMIT = 50
HALT = "scheduler-inflight"


class Uncertain(RuntimeError):
    """Credential or mutation outcome requires operator reconciliation."""


ROLE_PERMISSIONS = {
    "evidence": {"metadata": "read", "contents": "read", "issues": "read",
                 "pull_requests": "read", "actions": "read", "checks": "read",
                 "statuses": "read"},
    "protection": {"metadata": "read", "administration": "read"},
    "merge": {"metadata": "read", "contents": "write"},
}


def scheduler_authorization(gh, base, pin, execute):
    body = (ROOT / Path(SCHEDULER_PATH).name).read_bytes()
    gate.require(hashlib.sha256(body).hexdigest() == pin, "scheduler pin differs")
    remote = gh.request(f"/contents/{SCHEDULER_PATH}?ref={base}")
    gate.require(remote.get("path") == SCHEDULER_PATH and remote.get("type") == "file"
                 and remote.get("encoding") == "base64"
                 and base64.b64decode("".join(remote["content"].splitlines()), validate=True) == body,
                 "scheduler differs from live main")
    if execute:
        comments = gh.pages(f"/issues/{SCHEDULER_ISSUE}/comments")
        owner = gate.latest(c for c in comments if gate.is_id(c, "user", gate.OWNER_ID)
                            and not c.get("performed_via_github_app")
                            and c["body"].startswith((ENABLE, REVOKE)))
        gate.require(gate.unchanged(owner) and owner["body"] == ENABLE + pin + " NO-DEPLOY",
                     "missing, edited or revoked scheduler activation")
        return owner["id"]
    return None


def candidates(gh, base):
    # A full first page is ambiguous; do not silently ignore another page.
    rows = gh.request(f"/pulls?state=open&base=main&sort=created&direction=asc&per_page={LIMIT}")
    gate.require(type(rows) is list and len(rows) < LIMIT, "queue exceeds bounded discovery")
    eligible = []
    for pr in rows:
        gate.require(type(pr["number"]) is int and pr["number"] > 0
                     and pr["state"] == "open" and type(pr["draft"]) is bool,
                     "malformed queue")
        if pr["draft"]:
            continue
        if (pr["head"].get("repo") or {}).get("id") != gate.REPO_ID:
            continue
        if not re.fullmatch(r"codex/[1-9][0-9]*", pr["head"]["ref"]):
            continue
        gate.require(pr["base"]["repo"]["id"] == gate.REPO_ID
                     and pr["base"]["ref"] == "main"
                     and gate.SHA.fullmatch(pr["head"]["sha"])
                     and gate.SHA.fullmatch(pr["base"]["sha"]), "candidate identity differs")
        if pr["base"]["sha"] != base:
            continue
        eligible.append((pr["number"], pr["head"]["sha"]))
    gate.require(len(set(n for n, _ in eligible)) == len(eligible), "duplicate queue candidate")
    return sorted(eligible)


def strict_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("nonfinite JSON number")


def finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite JSON number")
    return number


def exact_repo_ids(value):
    return type(value) is list and len(value) == 1 and type(value[0]) is int and value[0] == gate.REPO_ID


class Broker:
    """Trusted external program contract, not a credential issuer implementation."""
    def __init__(self, executable, ca_file):
        self.executable = executable
        self.env = {"SSL_CERT_FILE": str(ca_file)}

    def call(self, operation, role, token=None):
        # No shell, inherited environment, key files, token arguments or logs.
        data = json.dumps({"token": token}).encode() if token is not None else b""
        try:
            result = subprocess.run([str(self.executable), operation, role], input=data,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    env=self.env, timeout=30, check=True)
            return json.loads(result.stdout, object_pairs_hook=strict_pairs,
                              parse_constant=reject_constant, parse_float=finite_float)
        except Exception:
            raise Uncertain("broker operation unconfirmed") from None

    @contextmanager
    def lease(self, role):
        row = self.call("mint", role)
        token = row.get("token") if isinstance(row, dict) else None
        if type(token) is not str or not token or any(c.isspace() for c in token):
            raise Uncertain("no revocable credential received")
        try:
            now = datetime.now(timezone.utc)
            expiry = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
            gate.require(exact_repo_ids(row["repository_ids"])
                         and row["permissions"] == ROLE_PERMISSIONS[role]
                         and exact_repo_ids(row["installation_repository_ids"])
                         and row["installation_permissions"] == ROLE_PERMISSIONS[role]
                         and row["repository_selection"] == "selected"
                         and type(row["installation_id"]) is int and row["installation_id"] > 0
                         and now + timedelta(minutes=5) < expiry <= now + timedelta(hours=1),
                         "unverified credential scope or expiry")
            yield token, row["installation_id"], expiry
        finally:
            response = self.call("revoke", role, token)
            if type(response) is not dict or set(response) != {"revoked"} or response["revoked"] is not True:
                raise Uncertain("credential revocation unconfirmed")


@contextmanager
def scheduler_lock(directory):
    # Separate scheduler lock: child retains actuator's own exclusive state lock.
    with act.exclusive_state(directory) as dfd:
        fd = os.open("scheduler.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        try:
            info = os.fstat(fd)
            gate.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                         and info.st_mode & 0o077 == 0, "unsafe scheduler lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except Exception:
            os.close(fd)
            raise
    try:
        yield
    finally:
        os.close(fd)


def check_state(directory, *, during_cycle=False):
    with act.exclusive_state(directory) as dfd:
        gate.require(not act.exists(dfd, "pending.jsonl")
                     and (during_cycle or not act.exists(dfd, HALT)),
                     "operator reconciliation required")


def begin_cycle(directory):
    with act.exclusive_state(directory) as dfd:
        fd = os.open(HALT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=dfd)
        with os.fdopen(fd, "wb") as journal:
            journal.write(b"cycle started; manual reconciliation if interrupted\n")
            journal.flush()
            os.fsync(journal.fileno())
        os.fsync(dfd)


def finish_cycle(directory):
    with act.exclusive_state(directory) as dfd:
        gate.require(not act.exists(dfd, "pending.jsonl"), "pending attempt remains")
        os.unlink(HALT, dir_fd=dfd)
        os.fsync(dfd)


def invoke(args, number, head, base, tokens):
    command = [sys.executable, "-I", "-B", str(ROOT / "racknerd_merge.py"),
               "--pr", str(number), "--head", head, "--base", base,
               "--bundle-sha256", args.bundle_sha256, "--execute", "--state-dir", str(args.state_dir)]
    env = {"SSL_CERT_FILE": str(args.ca_file), "GH_TOKEN": tokens[0],
           "GH_PROTECTION_TOKEN": tokens[1], "GH_MERGE_TOKEN": tokens[2]}
    completed = subprocess.run(command, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               check=True, timeout=180)
    answer = json.loads(completed.stdout)
    sha = answer.get("merge_sha")
    gate.require(type(sha) is str and gate.SHA.fullmatch(sha) and answer == {
        "state": "confirmed", "pr": number, "head": head, "base": base, "merge_sha": sha,
    }, "invalid actuator confirmation")
    return answer


def poll(args, broker):
    # All leases unwind, including preflight rejection and failed write.
    with ExitStack() as leases:
        evidence, eid, eexpiry = leases.enter_context(broker.lease("evidence"))
        protection, pid, pexpiry = leases.enter_context(broker.lease("protection"))
        gate.require(eid != pid and evidence != protection, "reader identities are not independent")
        gh = gate.GitHub(evidence, read_only=True)
        pg = gate.GitHub(protection, read_only=True)
        base = gh.main()
        gate.require(gate.SHA.fullmatch(base), "invalid live main")
        signature = scheduler_authorization(gh, base, args.scheduler_sha256, args.execute)
        # Known semantic denials may skip one candidate. Unknown/malformed API
        # data (including any other ValueError) ends the cycle without minting.
        ordinary_denials = {
            "PR is not a ready, open, mergeable candidate",
            "linked issue is not open",
            "missing, revoked or edited owner authorization",
            "missing, revoked, edited or stale explicit owner authorization",
            "protected change; explicit manual authorization required",
            "missing or edited trusted reviewer attestation",
            "latest exact-head/base CI is not successful",
            "review is stale, rejected, or outside approved scope",
            "CI jobs are missing, pending or unsuccessful",
            "latest check runs are missing, pending or unsuccessful",
            "current exact AUTO authorization/evidence required",
            "trusted gate status is absent, stale or unsuccessful",
            "base moved; update branch and repeat CI/review",
        }
        files = act.bundle_files()
        selected = None
        denied = 0
        for number, head in candidates(gh, base):
            values = (number, head, base, args.bundle_sha256, files, True)
            # True requests #9 activation; snapshot itself is strictly read-only.
            try:
                first = act.snapshot(gh, pg, *values)
            except ValueError as error:
                if str(error) not in ordinary_denials:
                    raise
                denied += 1
                continue
            gate.require(first == act.snapshot(gh, pg, *values), "preflight evidence changed")
            selected = number, head
            break
        if selected is None:
            return {"state": "empty", "denied": denied}
        number, head = selected
        gate.require(scheduler_authorization(gh, base, args.scheduler_sha256, args.execute) == signature,
                     "scheduler authorization changed")
        if not args.execute:
            return {"state": "read-only", "pr": number, "head": head, "base": base}
        check_state(args.state_dir, during_cycle=True)
        gate.require(min(eexpiry, pexpiry) > datetime.now(timezone.utc) + timedelta(minutes=5),
                     "reader credential too close to expiry")
        merge, mid, _ = leases.enter_context(broker.lease("merge"))
        gate.require(mid not in (eid, pid) and merge not in (evidence, protection),
                     "merge identity not independent")
        gate.require(scheduler_authorization(gh, base, args.scheduler_sha256, True) == signature,
                     "scheduler authorization changed")
        # #12 is last checked here. The unchanged child repeats #5, #9 and
        # issue gates, not #12; stopping an active unit is required for urgent
        # revocation, followed by readback/reconciliation of any pending attempt.
        # The child persists pending before one exact-head PUT and confirms it.
        try:
            return invoke(args, number, head, base, (evidence, protection, merge))
        except Exception:
            raise Uncertain("actuator outcome unconfirmed") from None


def configure_transport(ca_file):
    # Direct HTTPS for preflight; never forward a reader token to a redirected
    # endpoint or inherit proxy settings from an interactive shell.
    context = ssl.create_default_context(cafile=str(ca_file))
    urllib.request.install_opener(urllib.request.build_opener(
        urllib.request.ProxyHandler({}), act.NoRedirect(),
        urllib.request.HTTPSHandler(context=context)))


def run(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--broker", required=True, type=Path)
    parser.add_argument("--ca-file", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--scheduler-sha256", required=True)
    parser.add_argument("--bundle-sha256", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    try:
        gate.require(args.broker.is_absolute() and args.ca_file.is_absolute()
                     and act.DIGEST.fullmatch(args.scheduler_sha256)
                     and act.DIGEST.fullmatch(args.bundle_sha256), "invalid fixed inputs")
        configure_transport(args.ca_file)
        with scheduler_lock(args.state_dir):
            check_state(args.state_dir)
            # Even read-only mint/revoke may leave an unresolved credential.
            begin_cycle(args.state_dir)
            try:
                answer = poll(args, Broker(args.broker, args.ca_file))
            except Uncertain:
                # Retain in-flight marker even when there is no actuator pending.
                raise
            except Exception:
                # Ordinary failed read with all credentials revoked can stop this
                # cycle without permanently blocking future read-only checks.
                finish_cycle(args.state_dir)
                raise
            else:
                finish_cycle(args.state_dir)
        print(json.dumps(answer, sort_keys=True))
        return 0
    except Exception:
        print("BLOCKED: scheduler validation or operation failed; no automatic retry. "
              "Reconcile state and credentials before resuming.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(run())
