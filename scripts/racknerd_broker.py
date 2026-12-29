"""GitHub App credential broker candidate: one local socket request per process."""
import argparse
import base64
from contextlib import contextmanager
import errno
from datetime import datetime, timezone, timedelta
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import struct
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


ACL_ACCESS = "system.posix_acl_access"
ACL_DEFAULT = "system.posix_acl_default"
UNDEFINED_ID = 0xFFFFFFFF


def acl_value(fd, name, *, unsupported_absent=False):
    try:
        return os.getxattr(fd, name)
    except OSError as error:
        # No POSIX ACL on this inode/filesystem. Other errors are unknown.
        if error.errno == errno.ENODATA or (unsupported_absent and error.errno == errno.EOPNOTSUPP):
            return None
        raise


def exact_credential_acl(fd, permissions, uid):
    # Linux uapi/linux/posix_acl_{xattr,}.h: version 2 LE header, then
    # exactly five canonical <tag, perm, id> entries. Raw equality rejects
    # any truncation, extra/duplicate/unknown tag, malformed IDs or masks.
    require(type(uid) is int and 0 < uid < UNDEFINED_ID)
    expected = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in (
        (0x01, permissions, UNDEFINED_ID), (0x02, permissions, uid),
        (0x04, 0, UNDEFINED_ID), (0x10, permissions, UNDEFINED_ID),
        (0x20, 0, UNDEFINED_ID)))
    require(acl_value(fd, ACL_ACCESS) == expected)


def safe_root_directory(info):
    return stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022


def fd_mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        ids = [line.split(":", 1)[1].strip() for line in stream if line.startswith("mnt_id:")]
    require(len(ids) == 1 and ids[0].isascii() and ids[0].isdecimal())
    return ids[0]


def credential_mount(directory, directory_fd, file_fd):
    # Verify the actual opened FDs refer to the SAME dedicated read-only
    # mount, not merely a readonly ancestor or a same-mode ordinary path.
    require(os.fstatvfs(directory_fd).f_flag & os.ST_RDONLY
            and os.fstatvfs(file_fd).f_flag & os.ST_RDONLY)
    mount_id = fd_mount_id(directory_fd)
    require(fd_mount_id(file_fd) == mount_id)
    # mountinfo encodes spaces, tabs, newline and literal backslash.
    escaped = str(directory).replace("\\", "\\134").replace(" ", "\\040").replace("\t", "\\011").replace("\n", "\\012")
    with open("/proc/self/mountinfo", encoding="ascii", errors="surrogateescape") as stream:
        matches = [line.split() for line in stream if line.split(maxsplit=1)[0] == mount_id]
    require(len(matches) == 1 and len(matches[0]) >= 10
            and matches[0][4] == escaped and "ro" in matches[0][5].split(","))


def verify_key(fd, directory_fd, key, safe_ancestors):
    info = os.fstat(fd)
    uid = os.geteuid()
    require(stat.S_ISREG(info.st_mode))
    mode = stat.S_IMODE(info.st_mode)
    if mode in (0o400, 0o600):
        require(info.st_uid in (0, uid) and acl_value(fd, ACL_ACCESS, unsupported_absent=True) is None)
        return
    # The sole extra case is systemd's root-owned, exact named-user ACL
    # credential directory. Group mode bits are ACL MASK, never group access.
    directory = key.parent
    require(safe_ancestors and mode == 0o440 and info.st_uid == 0 and info.st_gid == 0
            and info.st_nlink == 1 and uid > 0
            and directory.parent == Path("/run/credentials")
            and directory.name.startswith("nixos-vps-merge-broker@")
            and directory.name.endswith(".service")
            and directory.name != "nixos-vps-merge-broker@.service"
            and directory == Path(os.environ.get("CREDENTIALS_DIRECTORY", ""))
            and key.name in {role + ".pem" for role in ROLES})
    parent = os.fstat(directory_fd)
    require(stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o550
            and parent.st_uid == 0 and parent.st_gid == 0 and parent.st_dev == info.st_dev)
    exact_credential_acl(directory_fd, 0x05, uid)
    require(acl_value(directory_fd, ACL_DEFAULT) is None)
    exact_credential_acl(fd, 0x04, uid)
    credential_mount(directory, directory_fd, fd)


@contextmanager
def opened_key(key):
    # Never resolve symlinks. Walk directory components by FD, and open the
    # final key relative to its actual parent. O_NONBLOCK prevents a FIFO
    # from blocking before regular-file validation.
    require(key.is_absolute() and ".." not in key.parts and bool(key.name))
    current = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        safe_ancestors = safe_root_directory(os.fstat(current))
        for part in key.parent.parts[1:-1]:
            next_fd = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            os.close(current)
            current = next_fd
            safe_ancestors = safe_ancestors and safe_root_directory(os.fstat(current))
        # O_RDONLY final parent is required for fgetxattr/fstatvfs.
        parent_name = key.parent.name if key.parent != Path("/") else "."
        directory_fd = os.open(parent_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
        try:
            fd = os.open(key.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory_fd)
            try:
                verify_key(fd, directory_fd, key, safe_ancestors)
                yield fd
            finally:
                os.close(fd)
        finally:
            os.close(directory_fd)
    finally:
        os.close(current)


def jwt(app_id, key, openssl, *, now=None):
    require(positive_id(app_id) and key.is_absolute() and openssl.is_absolute())
    now = int(time.time()) if now is None else now
    signing = b".".join((b64url(encode({"alg": "RS256", "typ": "JWT"})),
                         b64url(encode({"iat": now - 60, "exp": now + 480, "iss": str(app_id)}))))
    # The key comes only from this broker's credential mount. No PEM bytes in
    # Python, process arguments, logs, disk copies or inherited environment.
    with opened_key(key) as fd:
        result = subprocess.run([str(openssl), "dgst", "-sha256", "-sign", f"/proc/self/fd/{fd}"],
                                input=signing, pass_fds=(fd,), env={}, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=4, check=True)
        require(0 < len(result.stdout) <= 1024)
        return (signing + b"." + b64url(result.stdout)).decode()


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
