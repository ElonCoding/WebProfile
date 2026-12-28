# WebProfile: Technical Requirements (TRD)

| Need | Choice |
|---|---|
| Language | Python 3.12 |
| HTTP | httpx |
| robots.txt | urllib.robotparser |
| Address checks | ipaddress, socket |
| Command line | argparse |
| Signatures | signatures.json |
| Archive | Wayback CDX API |
| Tests | pytest, respx |

## Commands
    python main.py scope add example.com --approved-by "Owner name"
    python main.py check example.com

## Technical rules
- Automatic redirects off. Follow at most 3 by hand.
- Only http and https. Reject IP addresses and URLs containing a username.
- Page download cap: 2 MB.
- robots.txt: a 404 means allowed; a timeout or 5xx means do not fetch the page.
