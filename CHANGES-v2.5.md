# v2.5.0: voice alerts, and smaller SSL module additions

## Added
- Voice alerts in the dashboard: siren and spoken announcement for DOWN, recovery, expiry warnings, DNS changes and certificate issuer changes; repeats until acknowledged; on-screen banner with Acknowledge; volume, voice and repeat settings; works for every role.
- Phone call alerts through Twilio Voice for DOWN and urgent expiry alerts (3 days or less, expired), to several numbers, with a Send test button.
- Live alert feed for the dashboard (/api/live-alerts).
- SSL: 15-minute check interval, 15-day warning step (30, 15, 7, 3, 1), certificate details (valid from, names covered, fingerprint), alert when the issuer changes.

## Tested
- 29 checks for monitoring and calls (real local TLS servers and DNS server, simulated registry and Twilio): urgent alerts ring both phones, small warnings do not, the live feed, issuer change, crash recovery.
- 11 checks in a real browser for voice alerts, with the browser's speech output captured: spoken DOWN with siren, repeat, acknowledge stops repeats, recovery, one-click sound unlock after reload.
- All earlier suites re-run: 26 + 6 + 8 + 28 passed.

## Not tested
- Real speakers and voices (the test captured the text sent to the speech engine), real Twilio calls, the real registry service, DNS on your network.
