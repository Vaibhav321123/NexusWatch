# v3.9.0
- DOWN now means the server does not answer or answers with an error. A bad or expired certificate, a name that does not resolve, and 401/403/429/challenge replies are reported separately and are not downtime.
- SSL certificate and domain renewal checks are automatic for every website (certificates also on TLS ports of TCP monitors). Cards show the days left.
- The separate SSL and Domain monitor types are removed. Existing ones are merged into the matching website at first start, or converted into a website/port monitor. Back up before upgrading.
- Attack watch: each check counts once, needs more evidence, and ignores certificate errors, refusals and a stopped server.
