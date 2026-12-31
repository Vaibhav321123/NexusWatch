# v3.5.0: Locations (multi-region checks)

## Added
1. **Probe agents.** `agent.js` runs website and TCP checks from another region and reports to NexusWatch. Outbound connections only, Node 18+, one file (downloaded from your NexusWatch with the location's token).
2. **Locations page:** add, rename, pause, delete, rotate token; online / not reporting / never connected; install commands for curl, systemd and Docker.
3. **Partial-outage alerts:** "down from Singapore, up everywhere else", with the error seen in each place, and a recovery message. Confirmation by consecutive failures per location, a 10-minute cooldown against flapping, and no duplicate when the site is down everywhere (the normal DOWN alert covers that).
4. **Location offline / back** alerts when an agent stops reporting for 5 minutes.
5. **Monitor page:** Locations table with status, last response, 24-hour uptime and last check per place; choose which locations check the monitor. Overview "Needs attention" lists partial outages. Events: `region_down`, `region_up`, `agent_offline`, `agent_online`, `agent_add/edit/token/remove`.

## Side panel redesign
- New line icons for every item (Locations and Attack watch had none), section labels (Monitor, Protect, Review, Admin, Preferences), live badges (open incidents, suspected attacks, partial outages), a user card with avatar, role and My account / Sign out, and an ON marker for voice alerts.
- **Collapsed state fixed.** The expand arrow was invisible, items without an icon showed as empty boxes, and Alert settings and Voice alerts were not collapsed at all. Every item now shows its icon with a tooltip, badges become dots, and the user avatar stays.

## Fixed
- **Web monitor options were lost on restart.** `keyword`, expected status codes and the failure count (`confirm`) were accepted but never saved to the database. They are now stored (new columns, added automatically to existing databases). The test that documented this gap is no longer marked TODO.

## Settings (environment)
`REGION_CONFIRM` (default 2), `AGENT_PRIVATE_TARGETS=on`.

## Notes
- Upgrade: replace the code, keep `data/`, `npm install`, start. New tables and columns are created automatically.
- Not changed: a monitor is still marked DOWN by the checks from the NexusWatch server alone. Using the locations to confirm a home failure before alerting is a possible next step.

## Tests
New `test/regions.test.js` (8 tests, including a real agent process).
