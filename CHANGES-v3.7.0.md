# v3.7.0: edit monitors, public probe network, world map

## Added
1. **Edit a monitor** after creating it: name, address, port, expected status codes, keyword, DNS record and server, warning days, failure count, interval and alert emails (only the type is fixed). Validated like a new monitor; history is kept; the monitor is re-checked at once. The website-only fields are now hidden for other monitor types.
2. **Public probe network:** choose countries and NexusWatch has check-host.net check your website and TCP monitors from there, with no agent to install. Countries act as locations: partial-outage and recovery alerts, DOWN confirmation, map colours. Opt-in with an explicit consent (monitored addresses are sent to that service); private addresses are never sent; at most 12 countries; each site every 5 minutes or slower.
3. **World map** on every website/TCP monitor with locations: green where reachable, red where not, amber while waiting, pins per location, a square for this server. Updates with the page. Map data is bundled (Natural Earth, public domain); nothing is loaded from outside.
4. **Countries for locations:** own agents get a country (add, edit); "Where is this server?" sets the home country for the map.

## Settings (environment)
`CHECKHOST_BASE`, `PUBLIC_MIN_INTERVAL`, `PUBLIC_GAP_MS`, `PUBLIC_POLL_MS`, `PUBLIC_TICK_MS`.

## Notes
- Upgrade: replace the code, keep `data/`, `npm install`, start. New columns (`agents.country`, `agents.kind`) are added automatically.
- The public probe client follows the documented check-host.net API and is tested against a local stand-in. Try it with one site first, and keep the intervals polite.
- Public probes cannot reach private addresses and cannot check a page keyword.

## Tests
`test/monitor-edit.test.js` (5), `test/publicnet.test.js` (5).
