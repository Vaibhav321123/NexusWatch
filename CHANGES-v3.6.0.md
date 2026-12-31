# v3.6.0: fewer false alarms, no lost alerts

## Added
1. **DOWN is confirmed from other locations.** A failure seen only from the NexusWatch server waits (up to `REGION_HOLD_MINUTES`, default 10) while other locations can still reach the site. The alert goes out at once if any location also loses it, or when the wait runs out; nothing is sent if the server recovers on its own. Locations that are silent, stale or missing never delay an alert. DOWN alerts now show how each location sees the site. Events: `down_held`, `down_dismissed`. `CONFIRM_FROM_REGIONS=off` disables it.
2. **Persistent alert outbox.** Alerts are stored before sending, retried for about two hours (1, 2, 5, 10, 20, 30, 60 minutes), and survive a restart. Voice calls are not repeated for hours; anything older than 6 hours is dropped.
3. **Delivery banner** on every page for alerts that are stuck or gave up, with Retry now and Dismiss. Activity log: late deliveries, `alert_undelivered`, `alert_retry`, `alert_dismiss`. API: `GET /api/alerts/outbox`, `POST /api/alerts/outbox/retry|dismiss`.

## Settings (environment)
`CONFIRM_FROM_REGIONS`, `REGION_HOLD_MINUTES`, `OUTBOX_BACKOFF`, `OUTBOX_TICK_MS`.

## Notes
- Upgrade: replace the code, keep `data/`, `npm install`, start. The new `outbox` table is created automatically.
- While an alert is held, the failed checks still count in the uptime figures, because that is what this server saw.
- Not changed: a certificate, domain or DNS alert is never held; only website, TCP and ping DOWN alerts that have locations.

## Tests
`test/confirmdown.test.js` (3), `test/confirmdown-hold.test.js` (1), `test/outbox.test.js` (4).
