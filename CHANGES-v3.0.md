# v3.0.0: SQLite database, backups and data extraction

## Changed
- Storage moved from JSON files and log files to one SQLite database (data/nexuswatch.db). Tables for monitors, users, settings, sessions, check results, incidents, events, live state and hourly/daily statistics. Check results use a compact key-ordered table (32 bytes per result).
- Each check is saved in one transaction together with the statistics and monitor state it changes. A crash or kill -9 loses nothing that was saved.
- Startup no longer replays logs: it loads state and statistics from the database.
- Sessions survive restarts.
- The v2.x files are imported automatically on first start (monitors, accounts, settings, all history, events, incidents, DNS and certificate alert state) and moved to data/legacy-files-<time>/.
- The old single-file data.json import from v1 was removed.

## Added
- Data & backup page for admins: back up now, download a fresh backup, download any stored backup, export all data or one dataset (check results, events, incidents, monitors) as CSV or JSON Lines, all time or a date range, ZIP for everything.
- Daily automatic backups (last 7 kept), with sessions removed from the copy.
- `npm run restore -- <backup>`: validates the file (SQLite header, integrity check, required tables), keeps the current database aside, restores.
- Archiving: whole months of check results older than CHECK_RETENTION_DAYS (400) go to archive/ as compressed CSV and leave the database; all-time exports include them.
- Exports and backups are recorded in the Activity log. CSV cells are protected against spreadsheet formula injection.
- Built-in SQLite fallback (Node 22.13+) when better-sqlite3 cannot be installed; NEXUSWATCH_SQLITE=builtin forces it.

## Tested
- Import of real v2.5 data: password, settings decryption, history, incidents, no double import (27 checks together with backup, export and restore).
- Archiving, retention, built-in driver, kill -9, and 400,000 check results: startup 0.3 s, endpoints 3 to 15 ms, full export in about 1 s, backup in 0.25 s (12 checks).
- Data & backup page in a real browser including the downloads (12 checks).
- All earlier suites re-run on the database: 28 + 25 + 6 + 29 + 11.

## Not tested
- Very large databases (hundreds of millions of rows), Windows, and a real server restore on another machine.
