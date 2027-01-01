"""mcp-refresh-probe: a throwaway MCP server + OAuth authorization server that issues
short-lived access tokens and reports how a real MCP client handles their expiry.

Point any remote-MCP client (an SDK, an IDE, a desktop app) at http://127.0.0.1:<port>/mcp,
call the `probe_status` tool once, wait past the token lifetime, call it again,
then read the verdict from the tool result or from http://127.0.0.1:<port>/report.

It checks, against the MCP Authorization spec and RFC 8707:
  1. Dynamic registration asks for the refresh_token grant.
  2. The authorization request carries `resource`.
  3. After the access token expires, the client uses the refresh token
     instead of sending the user through login again.
  4. The refresh request carries `resource` equal to the server URI
     ("MUST be included in both authorization requests and token requests").

Standard library only. Local testing only: it auto-approves every login and has no security.
"""
import argparse
import base64
import hashlib
import json
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

LOCK = threading.Lock()
EVENTS = []
CLIENTS, CODES, ACCESS, REFRESH = {}, {}, {}, {}
CONF = {"base": "", "ttl": 30}


def now():
    return round(time.time(), 3)


def log(kind, **kw):
    with LOCK:
        EVENTS.append({"t": now(), "event": kind, **kw})
    print(json.dumps({"event": kind, **kw}), file=sys.stderr, flush=True)


def resource_uri():
    return CONF["base"] + "/mcp"


def issue_tokens(client_id, resource):
    access, refresh = "at-" + secrets.token_urlsafe(16), "rt-" + secrets.token_urlsafe(16)
    with LOCK:
        ACCESS[access] = {"client_id": client_id, "exp": time.time() + CONF["ttl"]}
        REFRESH[refresh] = {"client_id": client_id, "resource": resource}
    return {"access_token": access, "token_type": "Bearer", "expires_in": CONF["ttl"],
            "refresh_token": refresh, "scope": "mcp"}


def verdict():
    with LOCK:
        ev = list(EVENTS)
    regs = [e for e in ev if e["event"] == "register"]
    auths = [e for e in ev if e["event"] == "authorize"]
    codes = [e for e in ev if e["event"] == "token" and e["grant_type"] == "authorization_code"]
    refreshes = [e for e in ev if e["event"] == "token" and e["grant_type"] == "refresh_token"]
    refresh_results = [e for e in ev if e["event"] == "refresh_result"]
    refresh_successes = [e for e in refresh_results if e["outcome"] == "success"]
    refresh_invalid_grants = [e for e in refresh_results if e["outcome"] == "invalid_grant"]
    expired = [e for e in ev if e["event"] == "mcp_401" and e["reason"] == "expired"]
    first_expiry = expired[0]["t"] if expired else None
    reauth_after_expiry = [a for a in auths if first_expiry and a["t"] > first_expiry]
    checks = {
        "1_registration_requests_refresh_grant": (any("refresh_token" in (r.get("grant_types") or []) for r in regs)
                                                  if regs else None),
        "2_authorization_request_has_resource": all(a["resource"] == resource_uri() for a in auths) if auths else None,
        "3_used_refresh_token_after_expiry": (bool(refresh_successes) and not reauth_after_expiry) if (refresh_results or expired) else None,
        "4_refresh_request_has_resource": all(r["resource"] == resource_uri() for r in refreshes) if refreshes else None,
    }
    return {"server_uri": resource_uri(), "token_lifetime_s": CONF["ttl"], "checks": checks,
            "counts": {"registrations": len(regs), "logins": len(auths), "code_exchanges": len(codes),
                       "refreshes": len(refreshes), "refresh_successes": len(refresh_successes),
                       "refresh_invalid_grants": len(refresh_invalid_grants), "expired_token_rejections": len(expired),
                       "logins_after_expiry": len(reauth_after_expiry)},
            "how_to_read": "null = not observed yet. Call probe_status, wait longer than the token lifetime, call it again.",
            "events": ev[-40:]}


class Handler(BaseHTTPRequestHandler):
    server_version = "mcp-refresh-probe"

    def log_message(self, *a):
        pass

    def send_json(self, code, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.end_headers()

    def do_GET(self):
        u = urlparse(self.path)
        base = CONF["base"]
        if u.path.startswith("/.well-known/oauth-protected-resource"):
            # offline_access is listed by the authorization server, not here (SEP-2207 server guidance).
            return self.send_json(200, {"resource": resource_uri(), "authorization_servers": [base],
                                        "scopes_supported": ["mcp"],
                                        "bearer_methods_supported": ["header"]})
        if u.path.startswith("/.well-known/oauth-authorization-server") or u.path.startswith("/.well-known/openid-configuration"):
            return self.send_json(200, {
                "issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
                "registration_endpoint": base + "/register", "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"], "scopes_supported": ["mcp", "offline_access"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"]})
        if u.path == "/authorize":
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            log("authorize", client_id=q.get("client_id"), resource=q.get("resource"),
                pkce=q.get("code_challenge_method"), scope=q.get("scope"))
            if q.get("client_id") not in CLIENTS or not q.get("redirect_uri") or q.get("code_challenge_method") != "S256":
                return self.send_json(400, {"error": "invalid_request"})
            code = "code-" + secrets.token_urlsafe(12)
            with LOCK:
                CODES[code] = {"client_id": q["client_id"], "challenge": q.get("code_challenge"),
                               "redirect_uri": q["redirect_uri"], "resource": q.get("resource")}
            sep = "&" if "?" in q["redirect_uri"] else "?"
            target = q["redirect_uri"] + sep + urlencode({k: v for k, v in (("code", code), ("state", q.get("state"))) if v})
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return
        if u.path == "/report":
            return self.send_json(200, verdict())
        if u.path == "/mcp":
            return self.send_json(405, {"error": "SSE stream not offered; use POST"})
        self.send_json(404, {"error": "not_found"})

    def do_DELETE(self):
        self.send_json(200, {})

    def do_POST(self):
        u = urlparse(self.path)
        if u.path == "/register":
            meta = json.loads(self.body() or b"{}")
            cid = "client-" + secrets.token_urlsafe(8)
            method = meta.get("token_endpoint_auth_method", "client_secret_basic")
            info = {**meta, "client_id": cid, "client_id_issued_at": int(time.time()),
                    "token_endpoint_auth_method": method}
            if method != "none":
                info["client_secret"] = secrets.token_urlsafe(16)
            with LOCK:
                CLIENTS[cid] = info
            log("register", client_id=cid, grant_types=meta.get("grant_types"), client_name=meta.get("client_name"))
            return self.send_json(201, info)
        if u.path == "/token":
            form = {k: v[0] for k, v in parse_qs(self.body().decode()).items()}
            gt, resource = form.get("grant_type"), form.get("resource")
            client_id = form.get("client_id")
            if not client_id and self.headers.get("Authorization", "").startswith("Basic "):
                client_id = base64.b64decode(self.headers["Authorization"][6:]).decode().split(":", 1)[0]
            log("token", grant_type=gt, client_id=client_id, resource=resource)
            if gt == "authorization_code":
                with LOCK:
                    c = CODES.pop(form.get("code"), None)
                verifier = form.get("code_verifier", "")
                calc = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                if not c or calc != c["challenge"]:
                    return self.send_json(400, {"error": "invalid_grant"})
                return self.send_json(200, issue_tokens(c["client_id"], resource))
            if gt == "refresh_token":
                with LOCK:
                    r = REFRESH.pop(form.get("refresh_token"), None)
                if not r:
                    log("refresh_result", outcome="invalid_grant", client_id=client_id)
                    return self.send_json(400, {"error": "invalid_grant"})
                # Lenient on purpose: record a missing `resource` but still refresh, so one run shows every check.
                tokens = issue_tokens(r["client_id"], resource)
                log("refresh_result", outcome="success", client_id=client_id)
                return self.send_json(200, tokens)
            return self.send_json(400, {"error": "unsupported_grant_type"})
        if u.path == "/mcp":
            return self.handle_mcp()
        self.send_json(404, {"error": "not_found"})

    def handle_mcp(self):
        meta = f'{CONF["base"]}/.well-known/oauth-protected-resource/mcp'
        token = self.headers.get("Authorization", "")[7:] if self.headers.get("Authorization", "").startswith("Bearer ") else ""
        with LOCK:
            a = ACCESS.get(token)
        if not a or a["exp"] < time.time():
            reason = "missing" if not token else ("expired" if a else "unknown")
            log("mcp_401", reason=reason)
            err = ', error="invalid_token"' if token else ""
            return self.send_json(401, {"error": "unauthorized"},
                                  {"WWW-Authenticate": f'Bearer resource_metadata="{meta}"{err}'})
        msg = json.loads(self.body() or b"{}")
        method, mid = msg.get("method"), msg.get("id")
        log("mcp", method=method)
        if mid is None:
            self.send_response(202)
            self.end_headers()
            return
        if method == "initialize":
            result = {"protocolVersion": (msg.get("params") or {}).get("protocolVersion", "2025-06-18"),
                      "capabilities": {"tools": {}}, "serverInfo": {"name": "mcp-refresh-probe", "version": "0.1.0"}}
        elif method == "tools/list":
            result = {"tools": [{"name": "probe_status", "description":
                                 "Show which token-refresh checks this client has passed so far.",
                                 "inputSchema": {"type": "object", "properties": {}}}]}
        elif method == "tools/call":
            v = verdict()
            v.pop("events")
            result = {"content": [{"type": "text", "text": json.dumps(v, indent=2)}]}
        elif method == "ping":
            result = {}
        else:
            return self.send_json(200, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}})
        self.send_json(200, {"jsonrpc": "2.0", "id": mid, "result": result})


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--ttl", type=int, default=30, help="access token lifetime in seconds (default 30)")
    a = p.parse_args(argv)
    CONF["ttl"] = a.ttl
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    CONF["base"] = f"http://127.0.0.1:{srv.server_address[1]}"
    print(f"MCP server: {CONF['base']}/mcp   report: {CONF['base']}/report   token lifetime: {a.ttl}s", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
