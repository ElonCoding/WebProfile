# WebProfile: Security Rules
1. Check only sites you own or have written permission for.
2. No scope record, no network call to the target.
3. A scope record is a claim, not proof of ownership. Keep the written permission.
4. Every redirect host needs its own scope record and address check.
5. Block private, loopback, link-local and other non-public addresses.
6. Look only: no login, forms, password guessing or exploits.
7. Obey robots.txt and rate limits.
8. Never run scripts from a fetched page. Escape site text in reports.
9. Never commit scope.json, reports/ or secrets.
10. Share a report only with the site owner.

## Known gap
DNS can change between the address check and the request (DNS rebinding). Connect to the checked address before this ever runs as a public web service.
