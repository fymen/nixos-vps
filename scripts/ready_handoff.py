"""Read-only Ready handoff verifier. Never submits review, status or Ready."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
import ssl
import urllib.request

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("trusted_gate", ROOT / "merge_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def draft_identity(pr, number, head, base):
    gate.require(type(number) is int and number > 0 and pr.get("number") == number
                 and pr.get("state") == "open" and pr.get("merged") is False
                 and pr.get("draft") is True and pr.get("mergeable") is True
                 and pr["head"]["sha"] == head and pr["base"]["sha"] == base
                 and pr["base"]["ref"] == "main" and pr["head"]["repo"]["id"] == gate.REPO_ID
                 and pr["base"]["repo"]["id"] == gate.REPO_ID,
                 "not exact open mergeable draft")
    return (pr["head"]["ref"], pr["base"]["ref"], pr["changed_files"])


def ready_snapshot(gh, number, head, base):
    pr = gh.request(f"/pulls/{number}")
    identity = draft_identity(pr, number, head, base)
    proof, live_main = gh.verify(pr, with_evidence=True)
    attestation = proof["attestation"]
    gate.require(proof["result"].startswith("PASS AUTO:") and attestation["mode"] == "AUTO"
                 and attestation["pr"] == number and attestation["head"] == head
                 and attestation["base"] == base and live_main == base,
                 "only exact current independently attested AUTO may become ready")
    statuses = gh.pages(f"/commits/{head}/statuses")
    status = next((s for s in statuses if s["context"] == gate.CONTEXT), None)
    gate.require(status and status["state"] == "success"
                 and status["creator"]["login"] == "github-actions[bot]"
                 and type(status["id"]) is int and status["id"] > 0
                 and status["created_at"] >= max(proof["review_created_at"],
                                                  proof["approval_created_at"], proof["ci_updated_at"]),
                 "current trusted gate status does not match fresh independent evidence")
    gate.require(draft_identity(gh.request(f"/pulls/{number}"), number, head, base) == identity
                 and gh.main() == base, "draft or main changed")
    return {"pr": number, "head": head, "base": base, "evidence": proof,
            "status_id": status["id"], "status_created_at": status["created_at"]}


def verify(gh, number, head, base):
    gate.require(gate.SHA.fullmatch(head) and gate.SHA.fullmatch(base), "invalid exact commit")
    first = ready_snapshot(gh, number, head, base)
    gate.require(ready_snapshot(gh, number, head, base) == first, "handoff evidence changed")
    return {"state": "eligible-for-separately-authorized-ready-transition",
            "protection_verified": False, "proof": first}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def configure_transport(ca_file):
    gate.require(ca_file.is_absolute(), "fixed CA path required")
    context = ssl.create_default_context(cafile=str(ca_file))
    urllib.request.install_opener(urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context)))


def run(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--ca-file", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        token = os.environ.get("GH_TOKEN")
        gate.require(token, "trusted reader required")
        configure_transport(args.ca_file)
        print(json.dumps(verify(gate.GitHub(token, read_only=True),
                                args.pr, args.head, args.base), sort_keys=True))
        return 0
    except Exception:
        print("BLOCKED: no current independently attested AUTO Ready handoff.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(run())
