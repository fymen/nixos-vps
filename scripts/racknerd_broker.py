"""GitHub App credential broker candidate: one local socket request per process."""
import argparse
import base64
from datetime import datetime, timezone, timedelta
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("trusted_scheduler", ROOT / "racknerd_schedule.py")
scheduler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scheduler)
gate = scheduler.gate
ROLES = scheduler.ROLE_PERMISSIONS
MAX_BODY = 262144
MAX_LOCAL = 16384


def require(ok):
    if not ok:
        raise ValueError("broker validation failed")


def decode(raw):
    return json.loads(raw, object_pairs_hook=scheduler.strict_pairs,
                      parse_constant=scheduler.reject_constant, parse_float=scheduler.finite_float)


def encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode()


def bounded(stream, maximum):
    body = stream.read(maximum + 1)
    require(len(body) <= maximum)
    return body


def token_ok(token):
    return (type(token) is str and 0 < len(token) <= 4096 and token.isascii()
            and all(33 <= ord(c) <= 126 for c in token))


def positive_id(value):
    return type(value) is int and value > 0


def validate_config(value):
    # The deployment supplies private, externally verified App/installation IDs.
    require(type(value) is dict and set(value) == set(ROLES))
    for row in value.values():
        require(type(row) is dict and set(row) == {"app_id", "installation_id"}
                and all(positive_id(v) for v in row.values()))
    require(len({r["app_id"] for r in value.values()}) == len(ROLES)
            and len({r["installation_id"] for r in value.values()}) == len(ROLES))
    return value


def load_config(path):
    require(path.is_absolute())
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0)
        return validate_config(decode(bounded(stream, MAX_LOCAL)))


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def jwt(app_id, key, openssl, *, now=None):
    require(positive_id(app_id) and key.is_absolute() and openssl.is_absolute())
    now = int(time.time()) if now is None else now
    signing = b".".join((b64url(encode({"alg": "RS256", "typ": "JWT"})),
                         b64url(encode({"iat": now - 60, "exp": now + 480, "iss": str(app_id)}))))
    # The key comes only from this broker's credential mount. No PEM bytes in
    # Python, process arguments, logs, disk copies or inherited environment.
    fd = os.open(key, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.geteuid())
                and info.st_mode & 0o077 == 0)
        result = subprocess.run([str(openssl), "dgst", "-sha256", "-sign", f"/proc/self/fd/{fd}"],
                                input=signing, pass_fds=(fd,), env={}, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=4, check=True)
        require(0 < len(result.stdout) <= 1024)
        return (signing + b"." + b64url(result.stdout)).decode()
    finally:
        os.close(fd)


class API:
    def __init__(self, ca_file):
        require(ca_file.is_absolute())
        context = ssl.create_default_context(cafile=str(ca_file))
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), scheduler.act.NoRedirect(),
            urllib.request.HTTPSHandler(context=context))

    def request(self, method, path, token, expected, body=None):
        require(path.startswith("/") and not path.startswith("//") and token_ok(token))
        request = urllib.request.Request(
            "https://api.github.com" + path, method=method,
            data=encode(body) if body is not None else None,
            headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "nixos-vps-app-broker",
                     "Content-Type": "application/json", "Cache-Control": "no-cache"})
        with self.opener.open(request, timeout=4) as response:
            require(response.status == expected)
            if path.startswith("/installation/repositories?"):
                require(not response.headers.get("Link"))  # Do not trust a truncated page.
            raw = bounded(response, MAX_BODY)
            if expected == 204:
                require(not raw)
                return {"revoked": True}
            return decode(raw)


def owner(row):
    return (type(row) is dict and type(row.get("id")) is int and row["id"] == gate.OWNER_ID
            and row.get("login") == gate.REPO.split("/")[0] and row.get("type") == "User")


def repos(rows):
    require(type(rows) is list and len(rows) == 1)
    row = rows[0]
    require(type(row.get("id")) is int and row["id"] == gate.REPO_ID
            and row.get("full_name") == gate.REPO and owner(row.get("owner")))
    return [gate.REPO_ID]


class Broker:
    def __init__(self, api, config, directory, openssl):
        self.api = api
        self.config = validate_config(config)
        self.directory = directory
        self.openssl = openssl

    def revoke(self, token):
        require(token_ok(token))
        row = self.api.request("DELETE", "/installation/token", token, 204)
        require(type(row) is dict and set(row) == {"revoked"} and row["revoked"] is True)
        return row

    def installation(self, app_token, pin, role):
        data = self.api.request("GET", f"/app/installations/{pin['installation_id']}", app_token, 200)
        require(type(data.get("id")) is int and data["id"] == pin["installation_id"]
                and type(data.get("app_id")) is int and data["app_id"] == pin["app_id"]
                and type(data.get("target_id")) is int and data["target_id"] == gate.OWNER_ID
                and owner(data.get("account")) and data.get("target_type") == "User"
                and "suspended_at" in data and data["suspended_at"] is None
                and data.get("repository_selection") == "selected"
                and data.get("permissions") == ROLES[role])
        return data["permissions"]

    def mint(self, role):
        require(role in ROLES)
        pin = self.config[role]
        app_token = jwt(pin["app_id"], self.directory / (role + ".pem"), self.openssl)
        app = self.api.request("GET", "/app", app_token, 200)
        require(type(app.get("id")) is int and app["id"] == pin["app_id"]
                and owner(app.get("owner")) and app.get("permissions") == ROLES[role])
        installed_permissions = self.installation(app_token, pin, role)
        # UNRESTRICTED installation token: deliberately omit repository_ids and
        # permissions. Verify the actual full installation, not a narrowed token.
        row = self.api.request("POST", f"/app/installations/{pin['installation_id']}/access_tokens",
                               app_token, 201, {})
        token = row.get("token") if type(row) is dict else None
        require(token_ok(token))
        handed_off = False
        try:
            expiration = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
            now = datetime.now(timezone.utc)
            require(expiration.utcoffset() == timedelta(0)
                    and now + timedelta(minutes=5) < expiration <= now + timedelta(hours=1)
                    and row["permissions"] == ROLES[role] and row["repository_selection"] == "selected")
            access = self.api.request("GET", "/installation/repositories?per_page=100&page=1",
                                      token, 200)
            require(type(access.get("total_count")) is int and access["total_count"] == 1)
            repository_ids = repos(access["repositories"])
            if "repositories" in row:
                require(repos(row["repositories"]) == repository_ids)
            require(self.installation(app_token, pin, role) == installed_permissions)
            # Same unrestricted token, now verified to be exactly least privilege.
            result = {"token": token, "installation_id": pin["installation_id"],
                      "repository_selection": row["repository_selection"],
                      "installation_repository_ids": repository_ids,
                      "installation_permissions": installed_permissions,
                      "repository_ids": repository_ids, "permissions": row["permissions"],
                      "expires_at": row["expires_at"]}
            handed_off = True
            return result
        finally:
            if not handed_off:
                # Known token with malformed or excessive authority is never emitted.
                self.revoke(token)


def serve(broker, source, sink):
    request = decode(bounded(source, MAX_LOCAL))
    require(type(request) is dict and request.get("role") in ROLES)
    role = request["role"]
    if request.get("operation") == "revoke":
        require(set(request) == {"operation", "role", "token"})
        result = broker.revoke(request["token"])
        sink.write(encode(result))
        sink.flush()
        return
    require(request.get("operation") == "mint" and set(request) == {"operation", "role"})
    result = broker.mint(role)
    try:
        sink.write(encode(result))
        sink.flush()
    except Exception:
        # Client disappeared, so revoke if we know the returned token. If a
        # crash/unknown I/O outcome prevents cleanup, scheduler HALT remains.
        broker.revoke(result["token"])
        raise


def client(path, operation, role, source, sink):
    require(path.is_absolute() and role in ROLES and operation in ("mint", "revoke"))
    request = {"operation": operation, "role": role}
    if operation == "revoke":
        value = decode(bounded(source, MAX_LOCAL))
        require(type(value) is dict and set(value) == {"token"} and token_ok(value["token"]))
        request["token"] = value["token"]
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(25)
        connection.connect(str(path))
        connection.sendall(encode(request))
        connection.shutdown(socket.SHUT_WR)
        with connection.makefile("rb") as stream:
            result = decode(bounded(stream, MAX_LOCAL))
    sink.write(encode(result))
    sink.flush()


def run(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    service = commands.add_parser("serve")
    service.add_argument("--config", type=Path, required=True)
    service.add_argument("--ca-file", type=Path, required=True)
    service.add_argument("--openssl", type=Path, required=True)
    local = commands.add_parser("client")
    local.add_argument("--socket", type=Path, required=True)
    local.add_argument("operation", choices=("mint", "revoke"))
    local.add_argument("role", choices=tuple(ROLES))
    args = parser.parse_args(argv)
    try:
        if args.command == "serve":
            directory = Path(os.environ["CREDENTIALS_DIRECTORY"])
            require(directory.is_absolute())
            broker = Broker(API(args.ca_file), load_config(args.config), directory, args.openssl)
            serve(broker, sys.stdin.buffer, sys.stdout.buffer)
        else:
            client(args.socket, args.operation, args.role, sys.stdin.buffer, sys.stdout.buffer)
        return 0
    except Exception:
        # Never print exception body: it can contain an HTTP credential or a PEM path.
        print("BLOCKED: credential broker request unconfirmed; reconcile before retry.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(run())
