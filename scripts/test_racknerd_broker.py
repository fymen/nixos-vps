"""Offline App broker tests: generated ephemeral test key and synthetic transports."""
import base64
import copy
from datetime import datetime, timezone, timedelta
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import racknerd_broker as broker

gate = broker.gate
TOKEN = "synthetic-installation-token"
APP_TOKEN = "synthetic-app-jwt"
ROLE = "evidence"
OWNER = {"id": gate.OWNER_ID, "login": gate.REPO.split("/")[0], "type": "User"}
REPO = {"id": gate.REPO_ID, "full_name": gate.REPO, "owner": OWNER}
CONFIG = {role: {"app_id": 100 + n, "installation_id": 200 + n}
          for n, role in enumerate(broker.ROLES)}


class BrokerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.directory = Path(cls.temp.name)
        cls.openssl = Path(shutil.which("openssl"))
        cls.key = cls.directory / (ROLE + ".pem")
        subprocess.run([str(cls.openssl), "genpkey", "-algorithm", "RSA", "-pkeyopt",
                        "rsa_keygen_bits:2048", "-out", str(cls.key)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.key.chmod(0o600)

    def setUp(self):
        self.pin = CONFIG[ROLE]
        self.app = {"id": self.pin["app_id"], "owner": copy.deepcopy(OWNER),
                    "permissions": copy.deepcopy(broker.ROLES[ROLE])}
        self.installation = {"id": self.pin["installation_id"], "app_id": self.pin["app_id"],
                             "target_id": gate.OWNER_ID, "account": copy.deepcopy(OWNER),
                             "target_type": "User", "suspended_at": None, "repository_selection": "selected",
                             "permissions": copy.deepcopy(broker.ROLES[ROLE])}
        self.minted = {"token": TOKEN, "repository_selection": "selected",
                       "permissions": copy.deepcopy(broker.ROLES[ROLE]),
                       "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()}
        self.access = {"total_count": 1, "repositories": [copy.deepcopy(REPO)]}
        self.api = Mock()
        self.api.request.side_effect = self.request
        self.calls = []
        self.instance = broker.Broker(self.api, CONFIG, self.directory, self.openssl)

    def request(self, method, path, credential, status, body=None):
        self.calls.append((method, path, status, body))
        if path == "/app":
            return copy.deepcopy(self.app)
        if path == f"/app/installations/{self.pin['installation_id']}":
            return copy.deepcopy(self.installation)
        if path.endswith("/access_tokens"):
            self.assertEqual(method, "POST")
            self.assertEqual(body, {})  # No narrowing permissions or repositories.
            return copy.deepcopy(self.minted)
        if path.startswith("/installation/repositories?"):
            self.assertEqual(credential, TOKEN)
            return copy.deepcopy(self.access)
        if path == "/installation/token":
            self.assertEqual((method, credential, status), ("DELETE", TOKEN, 204))
            return {"revoked": True}
        self.fail("unexpected synthetic API endpoint")

    def mint(self):
        with patch.object(broker, "jwt", return_value=APP_TOKEN):
            return self.instance.mint(ROLE)

    def test_full_installation_token_mint(self):
        result = self.mint()
        self.assertEqual(result["repository_ids"], [gate.REPO_ID])
        self.assertEqual(result["installation_repository_ids"], [gate.REPO_ID])
        self.assertEqual(result["permissions"], broker.ROLES[ROLE])
        self.assertEqual(result["installation_permissions"], broker.ROLES[ROLE])
        self.assertEqual(result["token"], TOKEN)
        self.assertEqual([x[1] for x in self.calls], ["/app", "/app/installations/200",
                         "/app/installations/200/access_tokens",
                         "/installation/repositories?per_page=100&page=1", "/app/installations/200"])
        self.instance.revoke(result["token"])
        self.assertEqual(self.calls[-1][0], "DELETE")

    def test_jwt_signature_actual_openssl(self):
        now = 1234567890
        value = broker.jwt(self.pin["app_id"], self.key, self.openssl, now=now)
        h, p, signature = value.split(".")
        decode = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        self.assertEqual(json.loads(decode(h)), {"alg": "RS256", "typ": "JWT"})
        self.assertEqual(json.loads(decode(p)), {"iat": now - 60, "exp": now + 480,
                                                 "iss": str(self.pin["app_id"])})
        # Public test key and detached nonsecret signature are temporary fixtures.
        public = self.directory / "test.pub"
        sig = self.directory / "test.sig"
        subprocess.run([str(self.openssl), "pkey", "-in", str(self.key), "-pubout", "-out", str(public)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sig.write_bytes(decode(signature))
        subprocess.run([str(self.openssl), "dgst", "-sha256", "-verify", str(public),
                        "-signature", str(sig)], input=(h + "." + p).encode(),
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def test_real_serve_cli_mocked_https_and_generated_key(self):
        source = io.TextIOWrapper(io.BytesIO(b'{"operation":"mint","role":"evidence"}'))
        sink = io.TextIOWrapper(io.BytesIO())
        self.addCleanup(source.close)
        self.addCleanup(sink.close)
        # Python 3.14 argparse probes terminal size: a real non-TTY stream
        # raises OSError instead of returning a synthetic Mock file descriptor.
        with self.assertRaises(OSError):
            sink.fileno()
        with patch.object(broker, "API", return_value=self.api), patch.object(broker, "load_config", return_value=CONFIG), \
             patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(self.directory)}, clear=True), \
             patch.object(broker.sys, "stdin", source), patch.object(broker.sys, "stdout", sink):
            result = broker.run(["serve", "--config", "/trusted/config", "--ca-file", "/trusted/ca",
                                 "--openssl", str(self.openssl)])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(sink.buffer.getvalue())["token"], TOKEN)
        self.assertEqual(self.api.request.call_args_list[0].args[0:2], ("GET", "/app"))
        jwt_header = self.api.request.call_args_list[0].args[2]
        self.assertEqual(len(jwt_header.split(".")), 3)

    def denied_before_mint(self):
        with self.assertRaises(ValueError):
            self.mint()
        self.assertFalse(any(row[0] == "POST" for row in self.calls))

    def denied_after_mint(self):
        with self.assertRaises((ValueError, KeyError)):
            self.mint()
        self.assertEqual(self.calls[-1][0:2], ("DELETE", "/installation/token"))
        self.assertEqual(sum(row[0] == "DELETE" for row in self.calls), 1)

    def test_wrong_app_pin(self):
        self.app["id"] += 1
        self.denied_before_mint()

    def test_wrong_app_owner(self):
        self.app["owner"]["id"] = 42
        self.denied_before_mint()

    def test_wrong_installation_pin(self):
        self.installation["app_id"] += 1
        self.denied_before_mint()

    def test_installation_permissions_too_broad(self):
        self.installation["permissions"]["contents"] = "write"
        self.denied_before_mint()

    def test_app_permissions_too_broad(self):
        self.app["permissions"]["administration"] = "write"
        self.denied_before_mint()

    def test_all_repositories_selection(self):
        self.installation["repository_selection"] = "all"
        self.denied_before_mint()

    def test_suspended_installation(self):
        self.installation["suspended_at"] = "2026-01-01T00:00:00Z"
        self.denied_before_mint()

    def test_full_token_lists_extra_repository_revoke(self):
        self.access["total_count"] = 2
        self.access["repositories"].append({"id": 42})
        self.denied_after_mint()

    def test_unscoped_token_permissions_mismatch_revoke(self):
        self.minted["permissions"]["contents"] = "write"
        self.denied_after_mint()

    def test_unscoped_token_repositories_mismatch_revoke(self):
        self.minted["repositories"] = [{"id": 42}]
        self.denied_after_mint()

    def test_missing_known_token_metadata_revoke(self):
        del self.minted["expires_at"]
        self.denied_after_mint()

    def test_expired_known_token_revoke(self):
        self.minted["expires_at"] = datetime.now(timezone.utc).isoformat()
        self.denied_after_mint()

    def test_installation_changes_after_mint_revoke(self):
        original = self.request
        def changed(method, path, credential, status, body=None):
            if path.startswith("/installation/repositories"):
                self.installation["permissions"]["contents"] = "write"
            return original(method, path, credential, status, body)
        self.api.request.side_effect = changed
        self.denied_after_mint()

    def test_ambiguous_mint_unknown_token_no_retry(self):
        self.minted.clear()
        with self.assertRaises(ValueError):
            self.mint()
        self.assertEqual(sum(row[0] == "POST" for row in self.calls), 1)
        self.assertEqual(sum(row[0] == "DELETE" for row in self.calls), 0)

    def test_strict_json_reject_duplicates_and_nonfinite(self):
        for payload in (b'{"token":false,"token":true}', b'{"x":NaN}', b'{"x":1e999}'):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                broker.decode(payload)

    def test_client_disappearance_revokes_known_token(self):
        service = Mock()
        service.mint.return_value = {"token": TOKEN}
        sink = Mock()
        sink.write.side_effect = BrokenPipeError
        with self.assertRaises(BrokenPipeError):
            broker.serve(service, io.BytesIO(b'{"operation":"mint","role":"merge"}'), sink)
        service.revoke.assert_called_once_with(TOKEN)

    def test_distinct_role_pins(self):
        config = copy.deepcopy(CONFIG)
        config["merge"]["app_id"] = config["evidence"]["app_id"]
        with self.assertRaises(ValueError):
            broker.validate_config(config)

    def test_local_socket_client_and_one_shot_server(self):
        service = Mock()
        service.revoke.return_value = {"revoked": True}
        connection = Mock()
        connection.__enter__ = Mock(return_value=connection)
        connection.__exit__ = Mock(return_value=False)
        def send(data):
            response = io.BytesIO()
            broker.serve(service, io.BytesIO(data), response)
            connection.makefile.return_value = io.BytesIO(response.getvalue())
        connection.sendall.side_effect = send
        sink = io.BytesIO()
        with patch.object(broker.socket, "socket", return_value=connection) as factory:
            broker.client(Path("/trusted/test.sock"), "revoke", ROLE,
                          io.BytesIO(broker.encode({"token": TOKEN})), sink)
        factory.assert_called_once_with(broker.socket.AF_UNIX, broker.socket.SOCK_STREAM)
        connection.connect.assert_called_once_with("/trusted/test.sock")
        connection.shutdown.assert_called_once_with(broker.socket.SHUT_WR)
        self.assertEqual(json.loads(sink.getvalue()), {"revoked": True})
        service.revoke.assert_called_once_with(TOKEN)

    def test_anomalous_mint_revoke_failure_never_emits_token(self):
        self.minted["permissions"]["contents"] = "write"
        original = self.request
        def deny_revoke(method, path, credential, status, body=None):
            if method == "DELETE":
                self.calls.append((method, path, status, body))
                return {"revoked": 1}
            return original(method, path, credential, status, body)
        self.api.request.side_effect = deny_revoke
        sink = io.BytesIO()
        with patch.object(broker, "jwt", return_value=APP_TOKEN), self.assertRaises(ValueError):
            broker.serve(self.instance, io.BytesIO(b'{"operation":"mint","role":"evidence"}'), sink)
        self.assertEqual(sink.getvalue(), b"")
        self.assertEqual(self.calls[-1][0], "DELETE")

    def test_full_repository_listing_with_link_refuses(self):
        response = io.BytesIO(b'{"total_count":1,"repositories":[]}')
        response.status = 200
        response.headers = {"Link": '<https://api.github.com/installation/repositories?page=2>; rel="next"'}
        opener = Mock()
        opener.open.return_value = response
        with patch.object(broker.ssl, "create_default_context"), \
             patch.object(broker.urllib.request, "build_opener", return_value=opener):
            api = broker.API(Path("/trusted/ca"))
            with self.assertRaises(ValueError):
                api.request("GET", "/installation/repositories?per_page=100&page=1", TOKEN, 200)

    def test_api_transport_uses_fixed_https_and_204(self):
        response = io.BytesIO(b"")
        response.status = 204
        opener = Mock()
        opener.open.return_value = response
        with patch.object(broker.ssl, "create_default_context"), \
             patch.object(broker.urllib.request, "build_opener", return_value=opener):
            api = broker.API(Path("/trusted/ca"))
            self.assertEqual(api.request("DELETE", "/installation/token", TOKEN, 204), {"revoked": True})
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, "https://api.github.com/installation/token")
        self.assertEqual(req.get_method(), "DELETE")
        self.assertEqual(req.headers["Authorization"], "Bearer " + TOKEN)


if __name__ == "__main__":
    unittest.main()
