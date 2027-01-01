# mcp-refresh-probe

**Does your MCP client survive an expired access token?** This is a throwaway local MCP server with its
own OAuth authorization server. It hands out short-lived tokens and reports, for whatever client you
connect, whether that client refreshes correctly or sends the user back through login.

One Python file, standard library only, no install.

```sh
python3 mcp_refresh_probe.py --ttl 30
# MCP server: http://127.0.0.1:8765/mcp   report: http://127.0.0.1:8765/report   token lifetime: 30s
```

Add `http://127.0.0.1:8765/mcp` as a remote (streamable HTTP) MCP server in your client, approve the
login (it auto-approves), call the `probe_status` tool, wait longer than the token lifetime, call it
again. The tool result and `/report` show the verdict.

## What it checks

| # | Check | Source |
|---|---|---|
| 1 | Dynamic client registration asks for the `refresh_token` grant (the authorization server lists `offline_access`) | SEP-2207, as in the conformance scenario [`auth/offline-access-scope`](https://github.com/modelcontextprotocol/conformance/blob/main/src/scenarios/client/auth/offline-access.ts) |
| 2 | The authorization request carries `resource` = the MCP server URI | MCP Authorization spec, Resource Parameter Implementation |
| 3 | After the access token expires, the client uses its refresh token instead of a new login | OAuth 2.1 refresh flow |
| 4 | The **refresh** request also carries `resource` | the spec says `resource` "MUST be included in both authorization requests and token requests"; a refresh is a token request ([RFC 8707 §2.2](https://www.rfc-editor.org/rfc/rfc8707#section-2.2)) |

`null` means not observed yet. Check 3 requires a successful refresh response, not merely a refresh attempt. The report counts refresh attempts, successes and invalid-grant responses separately; an invalid grant can expose concurrent refresh-token reuse, but can also mean revocation or another invalid token. The authorization server is lenient on purpose: it records a missing
`resource` but still answers, so one run shows every check.

## Results so far

| Client | Version | Same process | After a restart (new client, stored tokens) |
|---|---|---|---|
| Claude Code | 2.1.316 (macOS) | 1–4 pass | 1–4 pass: a new `claude -p` process after expiry refreshed with `resource`, no second login. With a 60 s lifetime it refreshes before every request (refresh-ahead window); with 15 min, no extra refreshes |
| MCP Python SDK | 2.3.0 | 1–4 pass | **3 fails**: stored refresh token unused, second browser login ([python-sdk#3250](https://github.com/modelcontextprotocol/python-sdk/issues/3250), fix proposed in [#3263](https://github.com/modelcontextprotocol/python-sdk/pull/3263)) |

Reproduce: `examples/python_sdk_client.py` (needs `pip install mcp==2.3.0`); Claude Code steps are listed in `evidence/claude-code-2.1.316.json`. Raw output in `evidence/`.
Related client reports that this probe is meant to make easy to check:
[openai/codex#33403](https://github.com/openai/codex/issues/33403) (refresh omits `resource`),
[anthropics/claude-code#65036](https://github.com/anthropics/claude-code/issues/65036) (no automatic refresh; Claude Code 2.1.316 passed here against this server, so daily re-logins there likely depend on the server's refresh-token policy or another code path).

**Tested another client?** Open an issue with the `/report` output and the client version, and it goes in the table.

## Tests

`python3 -m unittest discover -s tests` runs a correct client and three wrong ones (refresh without
`resource`, login again instead of refreshing, no refresh grant and no `resource`). Each wrong one must
fail its check, so a probe that passed everything would fail its own tests.

## Not this

Not an authorization server for real use: it approves every login, keeps everything in memory, binds
to 127.0.0.1 only, and has no security. Not the official conformance suite; the general refresh check
is not covered there yet ([conformance](https://github.com/modelcontextprotocol/conformance) tests
SDK clients you can launch as a command; this probe is for any client, including desktop apps).

## License

MIT, see [LICENSE](LICENSE).
