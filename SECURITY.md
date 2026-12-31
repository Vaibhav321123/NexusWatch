# NexusWatch security

NexusWatch is built for one company, on one server, reached by a small team over the internet. This file lists what protects it, how to set it up, and what it does not protect against. Every control below has automated tests in `test/` (the test file is named in brackets).

## Set-up checklist for a public server
1. **Put a reverse proxy in front** (Caddy or nginx) that handles HTTPS, and let NexusWatch listen only on the machine itself:
   `NODE_ENV=production HOST=127.0.0.1 TRUST_PROXY=loopback npm start`
   Caddy: `app.example.com { reverse_proxy 127.0.0.1:3000 }`. nginx: `proxy_pass http://127.0.0.1:3000;` with `proxy_set_header X-Forwarded-For $remote_addr;` and `proxy_set_header X-Forwarded-Proto $scheme;`.
   Without a proxy, set `TLS_CERT` and `TLS_KEY` and NexusWatch serves HTTPS itself. Open only ports 80/443 in the firewall.
2. **Create the first administrator on the server**, with the app stopped: `npm run create-admin -- you@company.com`. A one-time password is printed once. At first sign-in you choose your own password and set up an authenticator app, and you save the 10 recovery codes.
3. **Set `NEXUSWATCH_KEY`** (a long passphrase kept outside the data folder). It encrypts the saved mail passwords, tokens and webhook addresses.
4. **Set up email** under Alert settings. Until you do, new-browser sign-in codes and security alert emails are off (the log says so at startup).
5. Keep `REQUIRE_2FA` at its default.
6. Take off-server copies of `data/backups/` and keep `NEXUSWATCH_KEY` somewhere separate.

NexusWatch prints a loud warning at startup if production mode has no proxy and no TLS, if `TRUST_PROXY` is set while the app listens on all interfaces, if it is not in production mode on a non-local address, and if two-step login is not required for administrators. [proxy.test.js]

## Settings
| Variable | Default | Meaning |
|---|---|---|
| `NODE_ENV=production` | off | Session cookies always get `Secure`; `Strict-Transport-Security` is always sent. Use it on any real server. |
| `TRUST_PROXY` | unset | `loopback` (proxy on the same machine, recommended), a number of hops, or the proxy's address/range. Unset: the connecting address is the client address and `X-Forwarded-For` is ignored. An invalid value stops the server. |
| `REQUIRE_2FA` | `admin,editor` | Roles that must set up an authenticator app before they can use anything. `all`, `none`, or a list. |
| `EMAIL_LOGIN_CODE` | `on` | `off` turns off the emailed code for new browsers (it only applies when email is set up). Use `off` if email breaks and locks people out. |
| `HASH_PARALLEL` | 2 | How many password hashes may run at once (each uses about 128 MB). |

## Controls
**First run.** There is no sign-up page. Admins create all other accounts under Team. `npm run create-admin` works only with the app stopped (a lock file stops it writing behind a running app) and prints a random 20+ character one-time password that must be changed at first sign-in. [firstrun.test.js]

**Passwords.** scrypt (N=2^17, r=8, p=1, random 16-byte salt, about 128 MB and 0.35 s per hash), run on worker threads with at most 2 at a time and a queue limit, so sign-ins never freeze the server and a flood cannot exhaust memory. Hashes from older versions are accepted once and upgraded at that sign-in. Unknown emails cost the same time as wrong passwords. Passwords need 10-256 characters with a letter and a number. argon2id is stronger on paper but Node 22 has no built-in version; scrypt at these settings is within OWASP's guidance. [passwords.test.js]

**Rate limits and lock-outs (kept in the database; a restart does not reset them).**
- One address: 20 failed sign-ins in 15 minutes blocks that address for 15 minutes.
- One account from one address: locks of 1, 5, 15 and 60 minutes after 5, 8, 11 and 14 failures. Capped at one hour, never permanent.
- One account from anywhere: after 10 failures, addresses and browsers that have never signed in to that account are held for 5 minutes (30 after 20, 60 after 40). An address that signed in within 30 days, or a browser the person chose to trust, is not held. So an attacker spreading guesses across many addresses cannot keep the real administrator out of their usual place, and the lock on new places always runs out.
- Also limited: password changes, second-step codes, and emailed codes (10 an hour per account). [ratelimit.test.js]

**Sessions.** A new random id at every sign-in (an id sent by the browser is destroyed, and a planted id is never accepted), and again when the password changes or two-step login is turned on. Ends after 12 hours without use or 14 days after sign-in. Only a hash of each id is stored. At most 20 per person. My account lists where you are signed in (browser, address, last used), can end one, end all others, or sign out everywhere (which also forgets trusted browsers). Changing a password ends all other sessions. [sessions.test.js]

**Two-step login.** Authenticator app (TOTP) is required for admins and editors by default, so nothing works until it is set up. A code works once (replay is refused). Ten recovery codes (`XXXXX-XXXXX`) are made when it is switched on, shown once, stored only as keyed hashes, each usable once; new ones can be made with the password. Required roles cannot turn it off. [twofa.test.js]

**Email code for new browsers.** After the password (and authenticator code, if on), a browser without a valid "trusted" cookie is sent a 6-digit code by email: expires in 10 minutes, 5 attempts, stored as a keyed hash, new code only after 60 seconds (5 per sign-in). "Trust this browser for 30 days" sets an HttpOnly cookie that works only for that account and is forgotten when the password changes or at "sign out everywhere". Codes are asked for only once the saved email settings have been shown to work (a connection check when Alert settings are saved, or a successful Send test); changing a mail field voids that until repeated, so mistyped settings cannot lock anyone out. If a working mail server later fails and the code cannot be sent, the sign-in fails (it does not let the person in); restart once with `EMAIL_LOGIN_CODE=off` to get in and fix it. [emailcode.test.js, emailverify.test.js]

**Cross-site request forgery.** Every request that changes something must carry `X-Requested-With: NexusWatch` and, if it has an Origin, the Origin must match the host. A request with neither is refused. Scripts using the API must send the header. Cookies are `SameSite=Lax`. [csrf.test.js]

**Outgoing requests (SSRF).** Private addresses are allowed (you monitor internal servers). Cloud metadata addresses are refused: `169.254.0.0/16` (AWS, Google, Azure, DigitalOcean and others), `100.100.100.200`, `192.0.0.192`, `168.63.129.16`, `fd00:ec2::/32`, `fd20:ce::/32`, and the names `metadata.google.internal` and similar. Every name is resolved and every answer checked, in all spellings (decimal `2852039166`, hex `0xA9FEA9FE`, octal, short forms, IPv6, IPv4-in-IPv6, NAT64, 6to4, Teredo). The connection is then made to the checked address itself, so DNS cannot change in between. Redirects are followed at most 5 times with the same check at each step, and only for GET. This covers website, TCP, SSL, ping, DNS-server and webhook targets, when saved and again every time they are used. [ssrf.test.js]

**Security alert emails** to all administrators (plus extra addresses in Alert settings, plus the person concerned): an administrator signing in from a new address, two-step login turned off or reset, a password changed or reset, 5 or more failed sign-ins for an account (once an hour per account), and a recovery code used to sign in. The emails never contain passwords or codes. Each is also recorded in the Activity log. [securityalerts.test.js]

**Browser protections.** Content-Security-Policy (no inline or outside scripts, no framing, no plugins), `Permissions-Policy` (camera, microphone, location, payment, USB and similar off), `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` and `Cross-Origin-Embedder-Policy`, `X-Frame-Options`, `nosniff`, `no-referrer`, `no-store`. Errors are short JSON with no stack traces. [headers.test.js]

**Other.** Mail passwords, tokens and webhook addresses are encrypted in the database and shown as `********`. Backups exclude live sessions, pending codes, rate-limit counters and trusted browsers. Exports defuse spreadsheet formulas. Roles are checked on every request.

## What it does not protect against
- **Someone with access to the server.** They can read `NEXUSWATCH_KEY` from the environment, run `RESET_PASSWORD`, and read everything.
- **A compromised mailbox plus the password**, for people without an authenticator app. Admins and editors have both.
- **Internal probing by editors and admins.** Because private addresses are allowed, a person with that role can point a monitor at an internal service and see only whether it answered (and its status code, or whether a keyword appeared). Give those roles only to people who may do that.
- **The SMTP host and the other fixed alert services** (Telegram, WhatsApp, SMS, Microsoft) are set by admins and are not address-checked.
- **A shared address.** Rate limits count by address; many staff behind one office address share the 20-failure limit.
- **Inline styles.** The pages use inline `style` attributes, so the policy allows them (`style-src 'unsafe-inline'`). Scripts are not affected.
- **Sessions are not tied to an address.** A stolen cookie works until it ends or is revoked.
- **HSTS** is sent without `preload`.

## Dependencies
`npm audit` reports 0 known vulnerabilities (checked 31 December 2026). nodemailer was upgraded (the old version had a high-severity advisory), and `glob` and `minimatch` are pinned to patched versions with `overrides` in `package.json` (they are used by the ZIP library for file patterns that NexusWatch never passes). Node 22 or newer is required. Run `npm audit` again before each release.

## Reporting a problem
Tell the person who runs your NexusWatch. Stop the service, keep `data/`, and check Alert settings and the Activity log for what happened.

## Attack watch (v3.4.0)
- Reading access logs and looking up network owners is limited to administrators. Both need the `X-Requested-With` header like every other change request.
- An uploaded log is held in memory while it is analysed (at most 26 MB, 300,000 lines, one analysis at a time) and then dropped. The activity log keeps only counts, never visitor addresses.
- Owner lookups accept public addresses only (private, loopback and link-local are refused), go through the same address guard as the monitors, and are cached for 6 hours. The address is sent to `rdap.org` and the regional registries.
- Everything taken from a log or a registry answer is escaped before it is shown.
- Per-check detail (`probes` table) holds no page content, only timings, status codes, error codes and the server address, and is deleted after `PROBE_RETENTION_DAYS` (default 3).

## Locations (v3.5.0)
- Agents authenticate with a random 192-bit token sent as a bearer token. Only a keyed hash is stored; the token is shown once. Rotating the token, pausing or deleting the location cuts it off immediately.
- An agent can fetch only the checks assigned to it (name, address, port, interval, keyword, expected status codes) and submit results for those monitors; results for other monitors, from the future or older than 6 hours are dropped. Bad tokens are rate-limited per address (20 per 10 minutes) and each agent per minute.
- The agent applies the same address guard as the server (cloud metadata addresses refused on every redirect). Private-address monitors are not sent to agents unless `AGENT_PRIVATE_TARGETS=on`.
- Agent endpoints use a bearer token, not the session cookie, so the browser-oriented login and role checks do not apply to them; the `X-Requested-With: NexusWatch` header is still required. Use https between agents and NexusWatch.

## Alert outbox and confirming DOWN (v3.6.0)
- The outbox stores each alert's subject, body and recipient addresses in the database for up to 7 days (30 for failures). It never stores channel secrets; those stay encrypted in settings and are read again at send time.
- Retry and dismiss need an editor or administrator account like any other change; everyone signed in can see the delivery banner, because monitor names and alert subjects are already visible to them.
- Holding a DOWN alert is bounded (`REGION_HOLD_MINUTES`) and only trusts locations that reported recently, so a failed or compromised location can delay an alert by at most that time, and cannot create one.

## Public probe network and edits (v3.7.0)
- The public network is off until an administrator ticks countries and confirms that monitored addresses are sent to check-host.net. Only monitors on public addresses are sent; private, loopback and cloud-metadata targets never leave the server. Requests use the same address guard as all other outbound traffic and a fixed host (`CHECKHOST_BASE`).
- Answers from the service are treated as untrusted: request ids and node names are pattern-checked, text is length-limited and escaped on screen, and a country can only be added if the service lists a probe there.
- Editing a monitor runs the same validation as creating one, and needs an editor or administrator; viewers cannot change anything.
