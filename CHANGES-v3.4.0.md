# v3.4.0: Attack watch

## Added
1. **Attack watch page** with a live diagnosis of every website and TCP monitor: DNS, network/connection layer, HTTPS handshake, web application, CDN (Cloudflare 52x and challenges), "NexusWatch is blocked", and "NexusWatch's own connection". Each finding has evidence, a confidence level, how to confirm it on the server and how to prevent it.
2. **Per-check detail:** the HTTP client now measures name lookup, connection, TLS and first-byte time, and records where a failure happened. Stored in a new `probes` table (kept 3 days, `PROBE_RETENTION_DAYS`).
3. **Alerts:** "Possible attack or overload" after about 90 seconds of an attack-like pattern, "Back to normal" afterwards, a flag on the Overview. `ATTACK_ALERTS=off` disables them.
4. **Access-log analysis** (administrators): busiest addresses with flags, pages, user agents, botnet-style or few-source classification, Cloudflare detection, block lists for nginx, ufw, iptables and Cloudflare. The log is read in memory and never stored.
5. **Owner lookup** (administrators): network operator, country, abuse contact (RDAP) and reverse DNS for an address.
6. Ready-made nginx, fail2ban and kernel settings and a prevention checklist.

## Notes
- Findings are patterns seen from outside and can be wrong; the page says so. Log analysis names addresses and network operators, not people.
- Upgrade: replace the code, keep `data/`, `npm install`, start. The new table is created automatically.

## Tests
New `test/attackwatch.test.js` (18 tests).
