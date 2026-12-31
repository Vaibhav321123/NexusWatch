# v3.3.0: security hardening

Details of every control are in SECURITY.md; each has tests in `test/`.

## What changed
1. **First run:** no web sign-up for the first account. `npm run create-admin -- email` makes the first administrator (app stopped; one-time password). `ALLOW_SIGNUP` stays off by default and never works while there are no accounts.
2. **Proxy and production:** loud startup warnings; the client address comes from `X-Forwarded-For` only when `TRUST_PROXY` is set (use `loopback`); `NODE_ENV=production` always sets the Secure cookie flag and HSTS.
3. **Rate limits** moved into the database (survive restarts); per-address, per-account-and-address (1/5/15/60 minute locks) and an account-wide lock that only applies to addresses and browsers the account has never used, capped at one hour.
4. **Passwords:** scrypt N=2^17 on worker threads, bounded concurrency, old hashes upgraded at the next sign-in.
5. **Sessions:** new id at every sign-in, 12-hour idle and 14-day absolute limits, a list of your sessions, sign out other sessions or everywhere.
6. **Two-step login:** required for admins and editors (`REQUIRE_2FA`), one-use codes, 10 hashed recovery codes; emailed 6-digit code for new browsers with 30-day trust.
7. **CSRF:** `X-Requested-With: NexusWatch` required on every request that changes something, in addition to the Origin check.
8. **SSRF:** metadata addresses refused after DNS resolution, in all spellings, on every redirect (5 at most), for website, TCP, SSL, ping, DNS-server and webhook targets. Private ranges stay allowed.
9. **Security alert emails:** new administrator address, two-step login turned off, password changed, 5+ failed sign-ins, recovery code used. New setting: extra recipients.
10. **Headers:** Permissions-Policy, Cross-Origin-Opener/Resource/Embedder-Policy, `object-src 'none'`; our own 404 pages; no stack traces. `npm audit`: 0 vulnerabilities (nodemailer 10, patched glob/minimatch). Node 22 or newer.

## Behaviour changes to know about
- Admins and editors must set up an authenticator app at their next sign-in. If email is set up, each browser asks for an emailed code once.
- Scripts that call the API must send `X-Requested-With: NexusWatch` on every request that changes data.
- A failed-sign-in lock now follows the account and address, not the account alone.
- The web sign-up for the very first account is gone (use `npm run create-admin`).
- `nodemailer` is now version 10 and `glob`/`minimatch` are pinned by `overrides` in package.json (security fixes).

## Still open
The web monitor options (page text, expected status, failure count) are still lost on restart; see CHANGES-v3.2.1.md.
