# WebProfile: Software Requirements (SRS)

## Functional
| ID | Requirement | Accept when |
|---|---|---|
| F-01 | Refuse to run without a scope record for the host | Error, zero network calls |
| F-02 | Read robots.txt and obey it | Disallowed page never requested |
| F-03 | Request the home page once; record status and headers | One page request plus robots.txt |
| F-04 | Detect technology from headers and page markers | No match gives "unknown" |
| F-05 | Check HSTS, CSP, X-Content-Type-Options, frame protection, Referrer-Policy | Present or missing, with fix |
| F-06 | Summarise Wayback history: first date, last date, sample count | Matches Wayback data |
| F-07 | Write JSON and Markdown reports | Every finding has source and time |

## Non-functional
| ID | Area | Requirement |
|---|---|---|
| N-01 | Safety | Block non-public addresses, also after redirects |
| N-02 | Reliability | 10 s timeout, max 2 retries; one failed source does not stop the run |
| N-03 | Politeness | Honest User-Agent with contact; 1 s or more between calls to one host |
| N-04 | Privacy | No page bodies or cookie values stored |
| N-05 | Portability | Python 3.12, Windows and Linux |

## Constraints
Only hosts you own or have written permission to check. Servers can hide or fake headers.
