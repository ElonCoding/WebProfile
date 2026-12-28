# WebProfile: Workflow

## One run
1. User adds a scope record.
2. User runs check.
3. scope.py: host listed? No: stop.
4. safety.py: address public? No: stop.
5. fetch.py: robots.txt, then the page. Each redirect repeats steps 3 and 4.
6. headers.py and tech.py read the response.
7. wayback.py asks the archive.
8. report.py writes JSON and Markdown.

If robots.txt disallows the page, skip steps 6 and the page request; still run steps 7 and 8.

## Build order
| Step | Build | Done when |
|---|---|---|
| 1 | scope.py, safety.py | Scope and address tests pass |
| 2 | fetch.py, headers.py | Header findings print |
| 3 | tech.py, signatures.json | Hints show evidence |
| 4 | wayback.py | History appears |
| 5 | report.py, main.py, README | Both reports from one command |

## Git
One branch per step. Merge only when tests pass.
