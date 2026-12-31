# v3.2.1: version reconciled, automated tests added

No features were added and nothing was refactored.

## Version
The code in the uploaded zip was newer than its package.json. package.json, the README and the changelog all said 3.0.0, but server.js, package-lock.json and the dashboard files had been edited two days after them, and the zip was named v3_2_1. There are no change notes for 3.1 or 3.2 in the package, so this file starts from what is actually there. The version is now 3.2.1 in package.json, package-lock.json (both places) and the README title, and the User-Agent that NexusWatch sends with website checks now reports the real version (it said 2.0).

## Added
- `npm test`: 49 tests in `test/` using Node's built-in test runner (node:test). Each file starts the real server on a free port with an empty temporary data folder, so tests never touch real data. Covers login and logout, roles, monitor creation, incident open and close, alerts through a fake webhook channel, backup and restore, and data export.
- `npm run check`: syntax check of every script, including `ux.js`, `login-fx.js` and the tests (before, `ux.js` and `login-fx.js` were not checked).

## Known problem found by the tests (not fixed in this step)
"Page must contain", "Expected status codes" and "Mark as down after N failed checks" are accepted when a web monitor is created or edited, but db.js has no columns for them. After a restart they are silently lost, and the monitor falls back to a plain status check with the default of 2 failures. The test for this is marked `todo` and will pass on its own once they are stored.

## Not covered by the tests
Real delivery by Microsoft 365, SMTP, Telegram, WhatsApp, SMS and phone calls (their addresses are fixed or need a privileged port); domain-expiry lookups (they call rdap.org); DNS-change monitoring; two-step login; archiving of old check results; a browser.
