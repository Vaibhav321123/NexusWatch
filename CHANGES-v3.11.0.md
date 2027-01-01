# v3.11.0
- Every website now has its DNS records (NS, MX, A, AAAA, TXT, CNAME) watched automatically, beside SSL and domain.
- The separate DNS monitor type is removed; existing ones are merged into websites at first start. Custom DNS servers are no longer supported (the system resolver is used).
- A and AAAA changes are recorded without an alert.
