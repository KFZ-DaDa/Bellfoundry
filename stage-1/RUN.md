# Exposure · stage 1

## Build and start

Use this directory as the build context. This command runs the API on
`http://127.0.0.1:8080` in the foreground.

```sh
docker build -t exposure:stage-1 . && docker run --name exposure-1 -e PORT=8080 -p 127.0.0.1:8080:8080 --cpus=2 --memory=3g exposure:stage-1
```

In Windows PowerShell, run these lines together.

```powershell
docker build -t exposure:stage-1 .
if ($LASTEXITCODE -eq 0) {
    docker run --name exposure-1 -e PORT=8080 -p 127.0.0.1:8080:8080 --cpus=2 --memory=3g exposure:stage-1
}
```

`GET /health` returns 200 after recovery. A new store starts without callers.
Initialize it with `POST /_test/reset` using the stage 1 reset document, or
`POST /_test/import` using an earlier `GET /_test/export` response. These test
endpoints are unauthenticated, can replace state, and expose credential history.
Keep them on a trusted interface and protect snapshots like credentials.

The image needs only the Python 3.12 standard library. It runs under a numeric
non-root user and needs no outbound connectivity. To change the listening port,
set `PORT` and adjust the container side of the mapping together.

## State and restart

The default container database is `/state/exposure.sqlite3`. Restart the same
container with `docker restart exposure-1`. For persistence when replacing the
container, mount a Docker volume at `/state` on the first run. Locally,
`python -B server.py` uses port 8080 and a database in the current directory
unless `PORT` and `EXPOSURE_DB` are set. Run one service process per database.

The service serializes API operations and commits the ordered command history
in SQLite WAL mode with full synchronization before sending a result. A reset
or verified import replaces the history in one transaction. Each write role
is a logical caller even after token rotation. The request path and canonical
JSON body identify retries, preserving array order. Following §4, a key binds
after identity, permissions, path and body validation. It keeps stale-time and
state refusals as well as successes.

Successful scans store ordered release references. Recovery restores each
receipt's original deployment settings, then walks scan history backwards
to find the uninterrupted affected interval for each open exposure. An
advisory cannot open before publication. Recorded plans survive recovery
without invoking the optimizer again. The portable archive uses compressed
blocks, a SHA-256 integrity check and validated replay. Its checksum detects
corruption and provides no authentication.

## Planning and verification

The planner sweeps released versions in numeric order, merging overlapping
ranges before counting their weight. For every eligible installation it checks
whether any newer release can close an exposure. It scores upgrades on the
exposures they remove, retain and introduce, including the original deadlines
of retained exposures. Among identical advisory sets it prefers the newest
release.

To avoid spending the request budget on low-priority work, the planner first
computes a ceiling on each eligible pair's gain. It stops only if no remaining
pair can reach the cutoff for a full plan of nonnegative gains. For conflicting
ranges it compares distinct advisory sets together in 64-bit fields of a Python
integer. It precomputes the reward for each possible number of overdue days
saved. Within one plan it shares calculations across versions with the same
exposures and the same distinct newer choices. It checks opening dates and
time to the next window for each installation, then applies criticality.

If the number of distinct advisory sets across releases times the number
of advisories for a package exceeds 65,536, the planner
can narrow its search to the lowest base-risk fixes plus a low-risk choice
from each of 16 sections of the distinct advisory sets in release order. It
still checks every installation for a possible fix. This can miss a better
destination when deployment-specific deadlines change the ranking.

The policy projects risk to the next maintenance window, with more weight on
risk per day when demand exceeds capacity. It uses integer arithmetic and
estimates the pre-exploitation multiplier as one plus likelihood divided by
1,000. This forecast affects ranking only. Summary risk uses the exact §11
weights. When the remaining fixes would increase projected risk, the planner
prefers eligible preventive upgrades that introduce no new known exposure.
It fills any remaining slots while a further fix is possible.

Run the following checks from this directory with Python 3.12. The tests use
temporary databases and loopback HTTP. No running service is needed.

```sh
python -B -m unittest discover -v
python -B comparison.py --seeds 3
python -B check_limits.py --weekly
python -B check_limits.py --days 180
```

The comparison applies each day's plan through scans and sums the resulting
daily loss. It compares §14, an immediate net-risk policy and the service on
the same deterministic synthetic quarters. The scenarios vary capacity,
publication bursts, overlapping risks and the reliability of likelihood
estimates. They measure policy tradeoffs on generated inputs. Future
publications, scans, exploitation and available slots are unknown to the
planner, so a lower loss on every possible quarter cannot be guaranteed.

The weekly check gives all 9,000 installations the same maintenance window.
It tests three plans on varied installations, then three after fresh imports
of a fleet with identical versions and 180,000 exploited, overdue exposures.
The latter checks the exact order of 1,000 upgrades and a risk total of
4,500,000,000. The 180-day scale run takes
several minutes. It creates 300 deployments,
3,000 releases and 600 advisories, runs full scans and 1,000-slot plans, then
rescans upgraded deployments. It compares the restored summary, first page
of exposures, selected retries and complete export after import and restart.
These timings cover application work and local SQLite recovery. The HTTP
contract tests separately exercise loopback transport and abrupt shutdown.
