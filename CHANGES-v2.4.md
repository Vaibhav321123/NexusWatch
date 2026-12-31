# v2.4.0: expiry and DNS-change monitoring, new overview page

## Added
- SSL certificate expiry monitor (days left, issuer, trust check, warnings at 30/14/7/3/1 days, renewed notice).
- Domain renewal monitor through RDAP (registrar, expiry date, same warning steps; unsupported registries show "not available" instead of alarming).
- DNS record monitor for NS, MX, A, AAAA, TXT and CNAME with a baseline, change alerts naming what was removed and added, and an optional DNS server to ask.
- Detail pages for each kind, alert and change history, and the events in the Activity log.
- Overview page: summary tiles, Needs attention list, filter tabs, grouped lists sorted by urgency.
- Crash safety: DNS baselines and "already warned" state are rebuilt from the event log; these monitors re-check straight after a restart.

## Tested
- 20 checks for the new monitors using real local TLS servers (certificates with 10, 3 and 60 days left, an expired one, an untrusted one), a local DNS server whose answers were changed during the test, and a simulated registry: thresholds fire once each, no repeat alerts, renewal detected, NS/MX changes and removals reported, crash and restart without a statistics snapshot.
- All earlier suites re-run on this version: 28 + 26 + 8 + 6 checks passed.
- Screens captured from a real browser with all monitor kinds.

## Not tested
- The real rdap.org service and real registries (the sandbox could not reach them; RDAP answers were simulated).
- DNS on your own network, and Microsoft 365, Telegram, WhatsApp, SMS delivery.

## Next ideas
Add expiring certificates, domains and DNS changes to the Reports page and CSV; alert on certificate chain problems such as a missing intermediate; watch CAA and SPF/DMARC TXT records by name; per-monitor edit of warning days from the detail page.
