# Shelf: hardening checklist for public exposure

Status: checklist and design targets, not a security audit. Shelf is alpha software. Some items are implemented (see `docs/` in the source tree, `server/ASSUMPTIONS.md` and the tests); others are goals. Check the code before relying on any of them.

If you expose Shelf to the internet, put it behind a TLS reverse proxy and make sure the origin is reachable only through that proxy.

## What Shelf itself should provide

| # | Item | Target |
|---|---|---|
| 1 | Login rate limit and lockout | Per IP 20 attempts/min; per account 5 failures in 15 min, then 15 min delay (progressive, not a hard lock). Failed and limited attempts give the same response text and timing. No user enumeration. |
| 2 | argon2 parameters | argon2id, m = 19456 KiB, t = 2, p = 1 (the OWASP minimum). Per-user random salt. Parameters stored with each hash so they can be raised later. Constant-time compare. |
| 3 | Secure cookies and CSRF | Session cookie `HttpOnly; Secure; SameSite=Lax` (PROTOCOL 8). CSRF token on every state-changing browser request. New session id at login. Idle timeout 8 h, absolute 14 days. Logout deletes the server-side session. |
| 4 | Request size limits | JSON API and `/mcp`: 1 MiB body. Note write: a per-note maximum (for example 4 MiB). Over the limit: 413, body not read. |
| 5 | Timeouts (inbound) | Read headers 10 s, read body 30 s, keep-alive idle 60 s, handler 30 s. Outbound peer calls already 3 s / 5 s budget. |
| 6 | HSTS | `Strict-Transport-Security: max-age=31536000` (no `includeSubDomains`, since it would apply to other names under the same domain). No `preload` until you decide. |
| 7 | Security headers and CSP | `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'`. `X-Content-Type-Options: nosniff`. `Referrer-Policy: no-referrer` (share secrets are in URLs). `Cache-Control: no-store` on logged-in and share pages. Viewer escapes all note content. |
| 8 | Audit log | Log: login ok and failed (no password, no hash), lockouts, token use denied, token and share create or revoke, peer calls (PROTOCOL 13 fields), admin changes. No note bodies, no tokens, no secrets. Rotate the log. |
| 9 | Peer replay cache and rate limits | Replay cache 5,000 per peer, 50,000 total, fail closed with `overloaded` (PROTOCOL 3). Token buckets per peer, per acting user, per agent token (PROTOCOL 12). Replay cache filled only after a signature verifies. |
| 10 | Token entropy | Agent token `shelf_at_` + 32 random bytes (256 bits). Share secret 256 bits. Invite nonce 128 bits. All from the OS random source. Stored as SHA-256 hashes (PROTOCOL 2, 8). |
| 11 | No unauthenticated routes except an explicit list | Allowed without login: `/healthz`, `/.well-known/shelf`, `/v1/peer/*` (signed), `/login` and its static files, `/view/...` only with a valid share secret, `/llms.txt` and `/skill.md`. Everything else returns 401 or 404. |
| 12 | Error messages without path leaks | Responses never show filesystem paths, stack traces, TOML or SQL errors. Unknown path and forbidden path look the same to a caller who has no grant (`not_found`, PROTOCOL 7). Viewer shows the same page for "no grant" and "missing". |
| 13 | trust_proxy and forwarded addresses | Use `CF-Connecting-IP` (or `X-Forwarded-For`) only when the TCP peer is in `trust_proxy`. Default empty: trust nothing. Rate limits and audit use the resolved client IP. |

## Reverse proxy and network

- Terminate TLS at the proxy; redirect HTTP to HTTPS; minimum TLS 1.2.
- Rate-limit `POST /login` and, once federation exists, `/v1/peer/*` at the proxy as well as in Shelf.
- Do not forward the Shelf port from your router; bind Shelf to loopback or a private address.
- Set `trust_proxy = true` in `shelf.toml` only when Shelf is reachable exclusively through your own proxy, so the first `X-Forwarded-For` hop can be trusted. If Shelf is directly reachable, leave it off, or clients can fake their address.
- Restrict any admin paths at the proxy if you can (for example by network or by an SSO layer).
- Share links are bearer secrets inside URLs. Proxy access logs record full URLs, so treat those logs as sensitive, keep the default expiry and revoke links you no longer need.

## What can go wrong

1. Client IP is wrong behind a proxy: with `trust_proxy` off, every client looks like the proxy and one attacker can lock out everyone through the login limit.
2. The origin is reachable without the proxy: all proxy-level protections are skipped.
3. A route is public by accident: keep a test that lists every route unauthenticated and checks the expected status.
4. Proxy or WAF rules challenge legitimate API clients (agents, MCP connectors): test them after enabling bot protection.
5. Share secrets leak through URLs, referrers, logs or screenshots.
6. Per-account lockout can become a denial of service against a known user name; Shelf uses sliding limits rather than a hard lock.

## Smoke tests (from outside your network)

```bash
curl -sI https://shelf.example.com/ | grep -iE '^(HTTP|strict-transport-security|content-security-policy|referrer-policy|x-content-type-options|cache-control)'
curl -s https://shelf.example.com/healthz
curl -s -w '\n%{http_code}\n' https://shelf.example.com/no-such-route
for i in $(seq 1 12); do curl -s -o /dev/null -w '%{http_code}\n' -X POST https://shelf.example.com/login -d 'name=nobody&password=wrong'; done
curl -s -o /dev/null -w '%{http_code}\n' -H 'Authorization: Bearer <TOKEN>' https://shelf.example.com/mcp
```
