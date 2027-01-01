"""The probe must pass a correct client and fail each known bad behavior. Standard library only.

Run: python -m unittest discover -s tests
"""
import base64
import hashlib
import json
import secrets
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mcp_refresh_probe as probe  # noqa: E402


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPEN = urllib.request.build_opener(NoRedirect)


def http(method, url, data=None, form=None, token=None):
    headers = {}
    body = None
    if data is not None:
        body, headers["Content-Type"] = json.dumps(data).encode(), "application/json"
    if form is not None:
        body, headers["Content-Type"] = urlencode(form).encode(), "application/x-www-form-urlencoded"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        r = OPEN.open(req)
        return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


class ProbeTest(unittest.TestCase):
    def setUp(self):
        probe.EVENTS.clear()
        for d in (probe.CLIENTS, probe.CODES, probe.ACCESS, probe.REFRESH):
            d.clear()
        probe.CONF["ttl"] = 1
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), probe.Handler)
        probe.CONF["base"] = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base, self.mcp = probe.CONF["base"], probe.CONF["base"] + "/mcp"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def login(self, cid, with_resource=True):
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        q = {"response_type": "code", "client_id": cid, "redirect_uri": "http://127.0.0.1:1/cb",
             "code_challenge": challenge, "code_challenge_method": "S256", "state": "s"}
        if with_resource:
            q["resource"] = self.mcp
        status, headers, _ = http("GET", self.base + "/authorize?" + urlencode(q))
        self.assertEqual(status, 302)
        code = parse_qs(urlparse(headers["Location"]).query)["code"][0]
        form = {"grant_type": "authorization_code", "code": code, "code_verifier": verifier, "client_id": cid,
                "redirect_uri": "http://127.0.0.1:1/cb"}
        if with_resource:
            form["resource"] = self.mcp
        status, _, body = http("POST", self.base + "/token", form=form)
        self.assertEqual(status, 200)
        return json.loads(body)

    def register(self, grants=("authorization_code", "refresh_token")):
        status, _, body = http("POST", self.base + "/register",
                               data={"redirect_uris": ["http://127.0.0.1:1/cb"], "grant_types": list(grants),
                                     "token_endpoint_auth_method": "none"})
        self.assertEqual(status, 201)
        return json.loads(body)["client_id"]

    def call(self, token):
        return http("POST", self.mcp, data={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                            "params": {"name": "probe_status", "arguments": {}}}, token=token)

    def checks(self):
        return probe.verdict()["checks"]

    def test_unauthenticated_request_points_to_metadata(self):
        status, headers, _ = http("POST", self.mcp, data={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(status, 401)
        self.assertIn("resource_metadata=", headers["WWW-Authenticate"])

    def test_correct_client_passes_all(self):
        cid = self.register()
        tok = self.login(cid)
        self.assertEqual(self.call(tok["access_token"])[0], 200)
        time.sleep(1.2)
        self.assertEqual(self.call(tok["access_token"])[0], 401)
        status, _, body = http("POST", self.base + "/token", form={"grant_type": "refresh_token", "client_id": cid,
                               "refresh_token": tok["refresh_token"], "resource": self.mcp})
        self.assertEqual(status, 200)
        self.assertEqual(self.call(json.loads(body)["access_token"])[0], 200)
        self.assertEqual(self.checks(), {"1_registration_requests_refresh_grant": True,
                                         "2_authorization_request_has_resource": True,
                                         "3_used_refresh_token_after_expiry": True,
                                         "4_refresh_request_has_resource": True})

    def test_refresh_without_resource_fails_check_4(self):
        cid = self.register()
        tok = self.login(cid)
        time.sleep(1.2)
        self.call(tok["access_token"])
        http("POST", self.base + "/token", form={"grant_type": "refresh_token", "client_id": cid,
                                                 "refresh_token": tok["refresh_token"]})
        c = self.checks()
        self.assertTrue(c["3_used_refresh_token_after_expiry"])
        self.assertFalse(c["4_refresh_request_has_resource"])

    def test_login_again_instead_of_refresh_fails_check_3(self):
        cid = self.register()
        tok = self.login(cid)
        time.sleep(1.2)
        self.call(tok["access_token"])
        self.login(cid)
        c = self.checks()
        self.assertFalse(c["3_used_refresh_token_after_expiry"])
        self.assertIsNone(c["4_refresh_request_has_resource"])

    def test_rejected_refresh_cannot_count_as_success(self):
        cid = self.register()
        tok = self.login(cid)
        time.sleep(1.2)
        self.assertEqual(self.call(tok["access_token"])[0], 401)
        status, _, _ = http("POST", self.base + "/token", form={
            "grant_type": "refresh_token", "client_id": cid,
            "refresh_token": "unknown-token", "resource": self.mcp})
        self.assertEqual(status, 400)
        self.assertFalse(self.checks()["3_used_refresh_token_after_expiry"])

    def test_concurrent_reuse_is_reported_separately_from_success(self):
        from concurrent.futures import ThreadPoolExecutor
        cid = self.register()
        tok = self.login(cid)
        time.sleep(1.2)
        self.assertEqual(self.call(tok["access_token"])[0], 401)
        barrier = threading.Barrier(2)
        def attempt(_):
            barrier.wait(timeout=5)
            return http("POST", self.base + "/token", form={
                "grant_type": "refresh_token", "client_id": cid,
                "refresh_token": tok["refresh_token"], "resource": self.mcp})[0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(attempt, range(2))), [200, 400])
        report = probe.verdict()
        self.assertEqual(report["counts"]["refresh_successes"], 1)
        self.assertEqual(report["counts"]["refresh_invalid_grants"], 1)
        self.assertTrue(report["checks"]["3_used_refresh_token_after_expiry"])

    def test_missing_refresh_grant_and_resource_fail_checks_1_and_2(self):
        cid = self.register(grants=("authorization_code",))
        self.login(cid, with_resource=False)
        c = self.checks()
        self.assertFalse(c["1_registration_requests_refresh_grant"])
        self.assertFalse(c["2_authorization_request_has_resource"])


if __name__ == "__main__":
    unittest.main()
