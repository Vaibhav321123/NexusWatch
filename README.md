# NexusWatch v3.10.0

Self-hosted monitoring for websites, servers and leased lines, plus SSL certificate expiry, domain renewal and DNS change alerts. Email alerts through Microsoft 365 (many recipients), Telegram, WhatsApp, SMS and webhooks (Teams, Slack). Dashboard, history, reports, team accounts with roles, and optional two-step login.

## Run
    npm install
    npm run create-admin -- you@company.com   # first run only, with the app stopped: makes the first administrator
    npm start            # http://localhost:3000
    npm run check        # syntax check of every script, including the tests
    npm test             # automated tests: starts real servers on free ports with temporary data; about 5 minutes on one CPU core; needs the openssl command

Needs Node 22 or newer. There is no sign-up page (admins add users under Team). For the first account, `create-admin` prints a one-time password, and you choose your own at first sign-in. For a public server read **SECURITY.md** first.

Environment variables:
- PORT (3000), HOST (127.0.0.1; 0.0.0.0 shares it on your network), DATA_DIR (./data)
- NODE_ENV=production: always-Secure cookies and HSTS. Use it on any real server.
- TLS_CERT and TLS_KEY: turn on HTTPS. TRUST_PROXY=loopback: when running behind nginx or Caddy on the same machine (see SECURITY.md).
- REQUIRE_2FA (admin,editor): who must set up an authenticator app. EMAIL_LOGIN_CODE=off: turns off the emailed code for new browsers.
- NEXUSWATCH_KEY: a passphrase that encrypts saved passwords and tokens. Keep it out of the data folder.
- CHECK_RETENTION_DAYS (400, minimum 30): how long individual check results stay in the database before older months move to the archive folder.
- BACKUP_KEEP (7): how many backups to keep in data/backups.
- NEXUSWATCH_SQLITE=builtin: use Node's built-in SQLite instead of better-sqlite3 (needs Node 22.13 or newer).

## Certificates, domains and DNS changes
Certificate and domain checks come with each website. DNS record monitors are added from New monitor. All use the same alert channels.

| Monitor | What it does | Alerts |
|---|---|---|
| SSL certificate expiry | Automatic for every HTTPS website, and for TCP monitors on ports 443, 465, 636, 853, 993, 995 and 8443. Read every 6 hours. | Warnings at 30, 15, 7, 3 and 1 days (editable per monitor), one per step, and a "renewed" notice. An expired or untrusted certificate is a separate warning, not a DOWN alert. |
| Domain renewal | Automatic for every website and TCP monitor with a public domain name. Asks the registry (RDAP, through rdap.org) once a day. | Same warning steps as certificates, and a renewed notice. |
| DNS records | Looks up NS, MX, A, AAAA, TXT or CNAME records. The first lookup is the starting point and sends nothing. | One alert when the list changes, naming what was removed and added; the new list becomes the starting point. Removing every record also alerts. |

Things to know:
- The full certificate chain is always checked. For certificates from an internal company CA, start the service with NODE_EXTRA_CA_CERTS=/path/to/company-root-ca.pem so they are trusted.
- Each certificate page shows who issued it, the dates, the names it covers and its fingerprint. An alert is sent if the issuer changes unexpectedly.
- Domain expiry needs the registry to offer RDAP. About 1,200 domain endings do; some country domains do not. For those, no domain countdown is shown and no alert is sent. It needs outbound HTTPS to rdap.org.
- DNS answers are cached by the DNS server that gives them, so a name-server change can take hours to show. To see changes sooner, put your own DNS server's IP in the "DNS server to ask" field.
- Lookup failures are reported as a "DNS problem" after 2 in a row (by default). They are not counted as downtime.
- DNS check intervals: 5 minutes to 6 hours (default 10 minutes).
- The starting point for DNS records and the "already warned" state are written to the event log, so a crash does not cause repeat alerts.

## Voice alerts
Two kinds, for when someone needs to hear about it:
1. **In the dashboard (free).** Click "Voice alerts" in the left menu and turn it on. The browser speaks "File server is down", with a siren first, and can also announce recoveries, expiry warnings and DNS changes. While a monitor stays down it repeats (30 seconds, 1 or 5 minutes) until someone presses Acknowledge on the red box at the bottom right. Choose the voice and volume, and press Test voice.
   - It works only while the dashboard is open on a computer with speakers, for example a monitoring display. Keep that browser window visible: browsers slow down hidden tabs.
   - Browsers allow sound only after one click on the page, so after a reload it shows "Click anywhere on this page to allow sound".
   - Settings are kept per browser. Acknowledging is per browser and lasts until the tab is closed. Everyone, including read-only users, can use it.
2. **A phone call (paid).** Alert settings > Voice call (Twilio). Phones ring and a voice reads the alert twice. It rings only for DOWN alerts and urgent expiry alerts (3 days or less, or expired), not for recoveries or small warnings. It uses the Twilio account and number from the SMS section. Twilio charges per minute, and trial accounts can only call verified numbers.

## Overview page
Key numbers at the top (monitors, 24-hour uptime, expiring soon, DNS changes), a Needs attention list (down monitors, expiring certificates and domains, recent DNS changes), filter tabs, and monitors grouped by kind with the most urgent first.

## People and access
- admin: everything. editor: add, edit, pause and delete monitors. viewer: read-only.
- Admins add people under Team members. A new account, or a password reset by an admin, must choose its own password at first sign-in.
- Everyone has My account: change password, set up two-step login (QR code for Microsoft Authenticator or similar; admins and editors must), save recovery codes, see where you are signed in and sign out everywhere.
- Sessions end after 12 hours without use or 14 days after sign-in. A browser you have not used before gets a 6-digit code by email (when email is set up); tick "trust this browser" to skip it for 30 days.
- Admin only: Alert settings, Activity log, Team members, test alerts.
- Locked out? Stop the service and start once with RESET_2FA=person@company.com (turns off their two-step login) or RESET_PASSWORD=person@company.com:NewPassword123 (sets a temporary password). Then start normally again without the variable.

## Microsoft 365 email (Graph API, free, no extra licence)
Ask your Microsoft 365 admin to do this once:
1. Entra admin center > App registrations > New registration, name it NexusWatch. Copy the Application (client) ID and Directory (tenant) ID.
2. Certificates & secrets > New client secret. Copy the secret VALUE.
3. API permissions > Add > Microsoft Graph > Application permissions > Mail.Send, then Grant admin consent.
4. Create a mailbox to send from (a shared mailbox such as nexuswatch@yourcompany.com needs no licence).
5. IMPORTANT: Mail.Send lets the app send as ANY mailbox. Limit it to the one sender mailbox with "RBAC for Applications" in Exchange Online (or the older Application Access Policy).
6. In NexusWatch: Alert settings > Email > enter tenant ID, client ID, secret and sender mailbox, add the alert emails, press Send test.

Other routes in Alert settings: custom SMTP, and Gmail (smtp.gmail.com, port 465, a Google App Password).

## Data, backups and extraction
Everything is stored in one SQLite database, `data/nexuswatch.db`: monitors, accounts, settings, every check result, incidents, events and the statistics. It runs inside NexusWatch, so there is no database server to install, and it is crash-safe (a power cut or `kill -9` loses nothing that was already saved).

SQLite is used through better-sqlite3, which `npm install` fetches. If that cannot be installed on your machine, NexusWatch uses the SQLite built into Node 22.13 or newer. Nothing else changes.

| In data/ | What it is |
|---|---|
| nexuswatch.db | The database (with nexuswatch.db-wal and -shm next to it while running). |
| backups/ | Daily backups, nexuswatch-YYYY-MM-DD.db.gz. The last 7 are kept. |
| archive/ | Check results older than 400 days, one compressed CSV per month. |
| secret.key | Encryption key for saved passwords and tokens, unless NEXUSWATCH_KEY is set. |

**Data & backup page (admin only)**
- Back up now, or download a fresh full backup. A backup holds everything. It does not hold live sign-in sessions or the encryption key.
- Every automatic and manual backup is listed with a Download link.
- Export your data: check results, events and incidents, or Everything as a ZIP of CSV files with a README. Choose all time (everything up to today, archived months included), the last 7, 30, 90 or 365 days, or your own dates. CSV opens in Excel; JSON Lines is for programs. Exports stream, so they work however large the data is.
- Every export and backup download is written to the Activity log.

**Restoring.** Stop NexusWatch, then run `npm run restore -- data/backups/nexuswatch-2026-12-01.db.gz`. It checks the file is a healthy NexusWatch database, keeps the current database as `before-restore-<time>.db`, and puts the backup in its place. Everyone signs in again. Saved email and phone settings can only be read with the same key as when the backup was made, so keep a separate copy of secret.key (or your NEXUSWATCH_KEY).

**Housekeeping, every 6 hours.** A backup is made if there is none for today. Whole months of check results older than CHECK_RETENTION_DAYS are written to archive/ and removed from the database, so the database stops growing without losing anything. Hourly statistics are kept 400 days and daily statistics forever, so reports stay instant.

**Measured size** (real database, 432,000 check results): 32 bytes per check result, plus about 0.3 MB per monitor for statistics. A compressed backup is about 8.5 bytes per check result.

| Setup | Checks per year | Database after a year | One backup (compressed) |
|---|---|---|---|
| 10 monitors, every 5 min | 1.05 million | about 35 MB | about 9 MB |
| 50 monitors, every 5 min | 5.3 million | about 185 MB | about 45 MB |
| 50 monitors, every 1 min | 26 million | about 865 MB | about 225 MB |
| 100 monitors, every 30 s | 105 million | about 3.4 GB | about 900 MB |

Past about 400 days, the oldest months leave the database for archive/ (about 5 to 10 bytes per check). Copy backups and archive/ to another machine or disk regularly. A backup of a very large database pauses checking for a few seconds while the copy is taken.

**Why SQLite and not MySQL or PostgreSQL.** One file, nothing extra to install or secure, easy backup and restore, and plenty fast for tens of thousands of checks a day. All database code lives in db.js, so moving to a server database later is a contained change.

## History and reports
- History: per-monitor and overall uptime, checks and average latency for 24 hours to 1 year, plus the latest checks.
- Monitor page: latest checks, plus a response-time chart for 24 hours, 7 days, 30 days or 1 year.
- Reports: weekly (7 days), monthly (30) and yearly (365). Uptime is sample-based (successful checks divided by all checks). Actual downtime is measured from incident open to close times, so it starts after the configured consecutive failures. Export CSV, or use Print / Save PDF.
- Hourly detail is kept for 31 days and daily detail for 366 days (UTC days).

## Editing a monitor
Open a monitor and press **Edit**. Everything you chose when creating it can be changed: name, address, port, expected status codes, page keyword, DNS record and server, warning days, failure count, check interval and the alert emails. Only the type (website, TCP, ping, ...) cannot change. The edit is validated exactly like a new monitor (a bad address, a cloud-metadata address or an invalid email is refused and nothing changes), the history is kept, and the monitor is checked again at once. If the address changes, its failure count and DNS baseline start fresh.

## Regional checks: public probe network and the world map
**Locations** now has two ways to check your sites from other parts of the world:
- **Public probe network (nothing to install).** Tick countries and NexusWatch has the free [check-host.net](https://check-host.net) service check your website and TCP monitors from probes in those countries. Each country then behaves like any other location: partial-outage alerts ("down in Germany, up everywhere else"), recovery messages, confirmation before a DOWN alert, and a colour on the map. Each site is checked every 5 minutes or slower (`PUBLIC_MIN_INTERVAL`), at most two checks at a time, so it suits your most important sites rather than hundreds. Needs an explicit confirmation, because the address of each monitored site is sent to check-host.net, which publishes results on its own pages. Private addresses are never sent. A page keyword cannot be checked this way. Which countries exist is decided by that service; for a place it does not cover (for example mainland China, or your office network) run your own agent.
- **Your own agents** as before, now with a country for the map.

**World map.** Every website and TCP monitor with locations shows a live map: countries where the site is reachable are green, countries where it is not are red, and amber means no recent result. A pin marks each location (with a count when a country has several), the square is this server (choose its country under "Where is this server?" on the Locations page). If a country holds several locations the worst one decides its colour. The map refreshes every few seconds with the page.

Settings (environment): `CHECKHOST_BASE`, `PUBLIC_MIN_INTERVAL` (seconds, default 300), `PUBLIC_GAP_MS`, `PUBLIC_POLL_MS`, `PUBLIC_TICK_MS`. The map shapes come from Natural Earth (public domain) and are built into `public/worldmap.js` by `tools/make-world.mjs`, so the map loads nothing from outside.

## Fewer false alarms: confirming DOWN from other locations
If you have Locations set up, a website or TCP monitor that fails from the NexusWatch server is **not** turned into a DOWN alert straight away when other locations can still reach it. That pattern usually means a problem on NexusWatch's own network, not an outage. Instead:
- the monitor shows "Checking…" with a notice, and the Overview lists it under "Needs attention";
- NexusWatch keeps checking. If any location also loses the site, the DOWN alert goes out immediately, and says "Also unreachable from Frankfurt, Singapore";
- if the NexusWatch server recovers by itself, nothing is sent (the activity log records "held" and "dismissed");
- if the failure from here lasts longer than `REGION_HOLD_MINUTES` (default 10), the DOWN alert is sent anyway, with a note that the fault may be on NexusWatch's own side.
Only locations that have reported recently count, so a silent or missing location never delays an alert. With no locations nothing changes. `CONFIRM_FROM_REGIONS=off` switches this off. Every DOWN alert now also lists how each location sees the site.

## Alerts that cannot be lost
Every alert is written to a persistent outbox before it is sent. It is tried three times at once, and if it still has not gone out it is retried after 1, 2, 5, 10, 20, 30 and 60 minutes (about two hours), also after a restart. Voice calls are tried once more and then stop, so a phone does not ring hours late. Anything older than 6 hours is dropped as too old to be useful.
- A banner on every page shows alerts that are stuck or gave up (channel, subject, tries, last error), with **Retry now** and **Dismiss** for editors and administrators.
- The activity log records late deliveries (`late`), give-ups (`alert_undelivered`) and manual retries.
- Settings: `OUTBOX_BACKOFF` (seconds, comma separated) and `OUTBOX_TICK_MS`. Sent entries are kept 7 days, others 30.

## Locations (checks from other regions)
Open **Locations** in the side menu. A *location* is a small probe agent (`agent.js`, Node 18+, no other dependencies) that you run on a cheap server in another country or network, for example Frankfurt, Singapore or New York. It only makes outbound connections: no port is opened there.

1. **Add the location** (administrators): give it a name and a place, and NexusWatch shows a token once together with the install commands (curl, systemd, Docker). The agent is downloaded from your own NexusWatch (`/api/agent/agent.js`, one file with the address guard built in).
2. **What it checks.** Every website and TCP monitor, from that place, at the monitor's own interval (at least every 30 seconds). Each monitor can opt out of some or all locations on its page ("Choose which locations check this monitor"). Monitors on private addresses stay home-only, because a private address means something different in every network (set `AGENT_PRIVATE_TARGETS=on` if all your agents sit on the same private network as the servers).
3. **The alert.** The monitor's own DOWN logic is unchanged and still runs from your NexusWatch server ("Home"). In addition, when a site fails from a location twice in a row (`REGION_CONFIRM`, or the monitor's own failure count) while it works from others, you get **PARTIAL OUTAGE: site is unreachable from Singapore** with the error seen there and the places that still work, and **Regional recovery** when it clears. If everything is down, only the normal DOWN alert is sent. A location that goes quiet for 5 minutes raises **Location offline**, because until it is back your sites are not being checked from there.
4. **On screen.** Each monitor page has a Locations table (status, response time, 24-hour uptime per place). The Overview lists partial outages under "Needs attention".

Requirements and limits: the agents must be able to reach NexusWatch over https (reverse proxy) or a VPN such as Tailscale; a NexusWatch on a private address cannot be reached from other regions. An agent can only read the checks assigned to it and write results for them; its token is stored as a keyed hash, can be rotated at any time, and stops working the moment the location is paused or deleted. Per-location results are kept 14 days.

## Attack watch (DoS / DDoS)
Open **Attack watch** in the side menu. It answers three questions.

1. **What is going wrong?** Every website and TCP check now records where it spent its time (name lookup, connection, HTTPS handshake, first byte) and where it failed. Every 30 seconds NexusWatch compares the last few checks of each site with that site's normal behaviour and says what the pattern looks like: DNS, network/connection layer (SYN or connection floods), HTTPS handshake, web application (request floods, overload), a CDN returning 52x errors or challenges, or NexusWatch itself being blocked. It also links sites on the same server address, and checks that NexusWatch's own internet connection is working before blaming your sites. A site that stays in an attack-like pattern for about 90 seconds is marked on the Overview and an alert "Possible attack or overload" is sent (and "Back to normal" afterwards). Each finding comes with the evidence, how to confirm it on the server, and prevention steps with ready-to-copy nginx, fail2ban and kernel settings.
2. **Who is sending the traffic?** Checks from outside cannot see that. Copy the end of the web server's access log (nginx or Apache, combined format) and load it on the page (administrators only). NexusWatch finds the busy period and lists the busiest addresses with flags (high volume, mostly errors, automation user agent, probing, login attempts), the most requested pages and user agents, tells a few-address flood from a botnet-style one, and builds block lists (nginx, ufw, iptables, Cloudflare rule). "Owner" looks up the network operator, country and abuse contact of an address (RDAP, plus reverse DNS). The log is read in memory and not stored; the activity log keeps only counts.
3. **How do I prevent it?** The page ends with a checklist: CDN or DDoS-protection service in front, origin locked to the CDN, per-visitor rate limits, caching, automatic banning, useful logs, and who to call.

**What it cannot do.** From outside, an attack cannot be proven: a busy day, a deployment or a backup looks the same. Findings are worded "looks like" and carry a confidence level. The log analysis names addresses and network operators, not people; attack traffic usually comes from hijacked machines, rented servers or proxies, so check a block list before you apply it. Sites behind Cloudflare show Cloudflare's addresses in the log until the real visitor address is logged (snippet on the page).

Settings (environment variables): `ATTACK_ALERTS=off` turns the attack alerts off; `PROBE_RETENTION_DAYS` (default 3) sets how long per-check detail is kept; `ATTACK_CONTROL_HOSTS` (default `1.1.1.1:443, 8.8.8.8:443, 9.9.9.9:443`) are the public servers used to check NexusWatch's own connection. Checks run every 5 minutes by default; for faster diagnosis during an attack use 30 seconds to 1 minute on the sites you care about (the evidence window is four checks, between 5 and 30 minutes).

## Upgrading
Stop the app, replace the code, keep the data/ folder, run `npm install`, start. **From v3.2.x to v3.3:** admins and editors will be asked to set up an authenticator app at their next sign-in; if email is set up, every browser asks for an emailed code once; scripts that call the API must send the header `X-Requested-With: NexusWatch` on every request that changes something; old passwords are upgraded to a stronger hash as people sign in; Node 22 or newer is needed; with NODE_ENV=production the cookie is Secure, so use HTTPS. See CHANGES-v3.3.0.md.
From v2.x (data kept in config.json, stats.json and logs/): on the first start, NexusWatch imports the monitors, accounts, settings, every check result and every event into the database, rebuilds the statistics, and moves the old files into data/legacy-files-<time>/. Nothing is deleted. Once you are happy, you can remove that folder. Importing 5 million check results takes a minute or two.
