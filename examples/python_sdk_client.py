"""Drive the official MCP Python SDK client against a running mcp-refresh-probe.

Case "same-process": log in, call the tool, wait past the token lifetime, call again.
Case "restart": log in in one client, then start a brand-new client with the same stored
tokens after the access token expired (what happens when a desktop app restarts).

Usage: python python_sdk_client.py http://127.0.0.1:8765/mcp same-process|restart
The "browser" step is automated: the authorize URL is fetched and the code read from the redirect.
"""
import asyncio
import json
import sys
from importlib.metadata import version
from urllib.parse import parse_qs, urlparse

import httpx2
from mcp import ClientSession
from mcp.client.auth import OAuthClientProvider, TokenStorage
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientMetadata

URL, CASE = sys.argv[1], sys.argv[2]
REDIRECT = "http://127.0.0.1:3030/callback"
LOGINS = {"n": 0}


class Memory(TokenStorage):
    def __init__(self):
        self.tokens = self.client = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client

    async def set_client_info(self, info):
        self.client = info


def provider(storage):
    pending = {}

    async def redirect_handler(auth_url):
        LOGINS["n"] += 1
        async with httpx2.AsyncClient() as c:
            r = await c.get(auth_url)
        q = parse_qs(urlparse(r.headers["location"]).query)
        pending["result"] = AuthorizationCodeResult(code=q["code"][0], state=q.get("state", [None])[0])

    async def callback_handler():
        return pending.pop("result")

    meta = OAuthClientMetadata(redirect_uris=[REDIRECT], client_name="mcp-python-sdk",
                               grant_types=["authorization_code", "refresh_token"],
                               token_endpoint_auth_method="none")
    return OAuthClientProvider(server_url=URL, client_metadata=meta, storage=storage,
                               redirect_handler=redirect_handler, callback_handler=callback_handler)


async def call_tool(p):
    async with create_mcp_http_client(auth=p) as http:
        async with streamable_http_client(URL, http_client=http) as (read, write, *_):
            async with ClientSession(read, write) as s:
                await s.initialize()
                r = await s.call_tool("probe_status", {})
                return json.loads(r.content[0].text)


async def main():
    base = URL.rsplit("/mcp", 1)[0]
    async with httpx2.AsyncClient() as c:
        ttl = (await c.get(base + "/report")).json()["token_lifetime_s"]
    storage = Memory()
    p = provider(storage)
    await call_tool(p)
    await asyncio.sleep(ttl + 1.5)
    if CASE == "restart":
        p = provider(storage)  # same stored client + tokens, fresh provider (a restarted app)
    try:
        await call_tool(p)
        outcome = "completed"
    except Exception as e:  # report, do not hide
        outcome = f"{type(e).__name__}: {e}"[:200]
    async with httpx2.AsyncClient() as c:
        report = (await c.get(base + "/report")).json()
    print(json.dumps({"client": "mcp (Python SDK)", "version": version("mcp"), "case": CASE, "outcome": outcome,
                      "browser_logins": LOGINS["n"], "checks": report["checks"], "counts": report["counts"]}, indent=2))


asyncio.run(main())
