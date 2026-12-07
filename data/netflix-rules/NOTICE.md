# Netflix managed destination snapshot

`source.txt` was supplied by a Blank VPN user as
`Netflix-Global-Domains-and-IP-Ranges.txt`. Its original source and licensing
were not provided. The build checks each domain and public canonical CIDR,
rejects duplicates, and publishes a checksum verified compressed snapshot.
All eight Netflix domains from the former Multi-Path preset are included.

This is a routing aid, not an official Netflix list. Addresses and domains may
be shared or become stale. Review and replace the source only when its
provenance and redistribution rights are confirmed.
