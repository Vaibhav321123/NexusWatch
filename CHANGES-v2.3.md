# v2.3.1 review of the v2.2 feature update

Each problem below was reproduced by running v2.2, then fixed and re-tested.

| # | Problem found in v2.2 | Effect | Fix |
|---|---|---|---|
| 1 | The page started before sign-in details loaded | Admins did not see "+ New monitor" until they left and returned to the page | Pages now load only after the account is known |
| 2 | The hidden attribute was overridden by CSS | Viewers saw the Team members link and the Alert settings button | Global [hidden] rule |
| 3 | Settings, events and test-alert were open to every role | A viewer could read tenant ID, sender mailbox, chat IDs, phone numbers and login history; editors could send test alerts | These routes are now admin only |
| 4 | Email alert condition checked only Graph or SMTP fields | In Gmail mode real DOWN and UP emails were never sent (only the Send test button worked) | Gmail and SMTP modes both handled |
| 5 | Two-step login sat in the admin-only dialog and its API was blocked for viewers | Only admins could turn on two-step login | New My account dialog for everyone; API allowed for all roles |
| 6 | No way to change or reset a password | Passwords set by an admin were permanent; a lost phone locked a person out for good | Change password, forced change for new and reset accounts, admin reset of password and 2FA, console recovery variables |
| 7 | Monitor page downloaded the whole year of checks and spread them into Math.max | Page crashed with about 150,000 checks (40 days at 30 s); chart ran right to left; "Recent checks" showed the oldest checks | Server-side summaries, range selector, newest checks first |
| 8 | History and reports re-read every raw log file on each request (every 8 s on the history page) | 19 MB of logs took 241 MB of memory; at production size the server would stall or fail on Node's 512 MB string limit | Answered from hourly and daily buckets: 11 ms and 109 MB for the same data |
| 9 | Print stylesheet kept the dark theme's light text | Printed or saved reports were near-white text on white paper | Print colours reset |
| 10 | CSV cells were not protected | A monitor named =HYPERLINK(...) would run as a formula in Excel | Cells starting with = + - @ are prefixed with an apostrophe |
| 11 | Download CSV link used the default link colour | Dark blue on a dark button | Fixed |
| 12 | The 8 second auto-refresh rebuilt the Team page | Name, email and password typed into Add a team member vanished, so no one could be added from the screen | Refresh now pauses while you type or hold unsent form text, and does not run on the Team page |

## Storage
Compact check lines (33.8 bytes against 66.8 for JSON), monthly files, gzip of finished months (6.7 bytes per check), retention (LOG_RETENTION_DAYS, default 400), streamed reading, snapshot every 5 minutes. Startup with 302,000 logged checks: 1.5 s (was 6.8 s before an update to the bucket code), 113 MB memory.

## Tests run on v2.3
- 28 end-to-end checks from the earlier build (security, encrypted settings, Graph and Telegram alerts through simulated services, crash recovery, two-step login, lock-out): all passed.
- 26 checks for this review (roles, forced password change, resets, QR code, series/history/report endpoints, CSV safety, compact log format, pages in a real browser): all passed.
- 8 checks for storage (old and new formats together, compression, retention, incidents read from compressed events, full rebuild from compressed logs): all passed.
- Not tested: real Microsoft 365, Telegram, WhatsApp, SMS and Gmail delivery; Windows; more than 300,000 checks.

## Enhancement ideas, most valuable first
1. Recovery codes for two-step login, and a setting to require it for admins.
2. SSL certificate expiry alerts, keyword and status-code checks, and a configurable failure count per monitor.
3. Maintenance windows (pause alerts, and exclude from reports).
4. Alert retries, escalation to a second person, and repeat reminders for long outages.
5. A watchdog for NexusWatch itself (a heartbeat to an outside service or a second instance), since nothing is sent if the host is down.
6. Scheduled weekly or monthly report emails with an attached PDF.
7. Microsoft Entra ID sign-in (OIDC), so people use company accounts and passwords stay out of NexusWatch.
8. Status page, monitor groups or tags, and CSV import of monitors.
9. Prometheus metrics endpoint for Grafana.
10. SQLite storage if you go beyond a few hundred monitors; Dockerfile, systemd unit and CI running the checks above.
