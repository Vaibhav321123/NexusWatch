# NexusWatch 3.8.0

- Scheduled checks are limited to 20 at once (`CHECK_CONCURRENCY`), longest overdue first. A freed slot is filled at once.
- Down alarm: red screen and a buzzer every 4 seconds until acknowledged, in dark, light and custom themes.
- Acknowledge is saved on the server (editors and admins), so it silences all open screens. View-only accounts can silence their own screen.
- A new outage rings again. Email and other alerts are unchanged.
- Added `.gitignore` so data and keys are not committed.
