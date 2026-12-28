# WebProfile: Test Plan
Tests use mocked responses and mocked DNS, so no internet is needed.

| ID | Test | Expected | Covers |
|---|---|---|---|
| T-01 | Host not in scope | Refused, no calls | F-01 |
| T-02 | robots.txt disallows page | Page not requested | F-02 |
| T-03 | Normal page | One page request, headers recorded | F-03 |
| T-04 | No known markers | "unknown" | F-04 |
| T-05 | No security headers | Five missing findings | F-05 |
| T-06 | Saved archive response | Correct dates and count | F-06 |
| T-07 | Full run | Both reports, source and time on every finding | F-07 |
| T-08 | Host resolves to 127.0.0.1 | Blocked | N-01 |
| T-09 | Redirect to private address | Blocked | N-01 |
| T-10 | Archive times out | Report written with a note | N-02 |
| T-11 | Two calls to one host | 1 s gap, User-Agent sent | N-03 |
| T-12 | Page sets a cookie | Value and body absent from report | N-04 |

N-05: run the suite on Windows and on Linux.
