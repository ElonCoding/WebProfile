# WebProfile: System Design

## Parts
| File | Job | Gives |
|---|---|---|
| main.py | Command line, runs the steps | exit code |
| scope.py | Add and check scope records (scope.json) | allowed or refused |
| safety.py | Resolve host, block non-public addresses | safe or blocked |
| fetch.py | robots.txt, one page, manual redirects | status, headers, page |
| headers.py | Security header checks | findings |
| tech.py | Match signatures.json | findings |
| wayback.py | Archive history | findings |
| report.py | Write reports/ | JSON, Markdown |

## Finding format
    {"type": "", "value": "", "host": "", "source": "", "confidence": "",
     "risk": "", "fix": "", "seen_at": ""}

## Scope record
    {"host": "", "approved_by": "", "added_at": ""}

## Errors
Scope or safety failure stops the run. A source failure adds a note to the report and the run continues.
