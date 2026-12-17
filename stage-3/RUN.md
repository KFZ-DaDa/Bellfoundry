# Exposure · stage 2

## Start the service

From this directory, build the image and start the API and dashboard together.

```sh
docker build -t exposure:stage-2 . && docker run --name exposure-2 -e PORT=8080 -p 127.0.0.1:8080:8080 --cpus=2 --memory=3g exposure:stage-2
```

In Windows PowerShell use these lines.

```powershell
docker build -t exposure:stage-2 .
if ($LASTEXITCODE -eq 0) {
    docker run --name exposure-2 -e PORT=8080 -p 127.0.0.1:8080:8080 --cpus=2 --memory=3g exposure:stage-2
}
```

The image runs as an unprivileged user with Python 3.12 and its standard
library. The server needs no outbound network. To change the port, change
`PORT` and the container side of the mapping together. `GET /health` returns
200 when recovery is complete.

A new database starts without callers. Initialize it with a JSON
`POST /_test/reset` containing teams, deployments, feed, scanner and ops
tokens, or use `POST /_test/import` with a complete export as the body.
These test endpoints are unauthenticated and can replace state or expose
credential history. Keep the service on a trusted interface and protect
exports like credentials.

Open [Fleet overview](http://127.0.0.1:8080/dashboard) and enter the ops
token. The page uses only its own origin. The five totals cover the fleet.
The ecosystem filter applies to the first 50 matching exposure rows.
Refresh keeps the filter and token. Lock fleet clears the display and the
token. A failed read clears all fleet data. The page uses no browser storage.
The dashboard sends ordinary tokens directly as Bearer credentials. When
the browser would trim or reject a token, it sends the percent-encoded
UTF-8 bytes with an explicit `X-Exposure-Token-Encoding: percent-utf8`
header. Without this marker the server treats percent signs literally.
Pasted line breaks appear as ␍ and ␊ when revealing the token.

## API and state

Use `Authorization: Bearer <token>` on protected routes. Each write also
requires an `Idempotency-Key` and a JSON body with a nondecreasing integer
`day`. After identity, authorization, path and body validation, keys bind to
a logical caller and survive token rotation. A matching retry replays the
first response, including stale-time and state refusals. Field order within
objects is immaterial. Array order, version spelling and explicit versus
omitted fields distinguish request bodies.

A package is its ecosystem plus its name. Omitted ecosystems default to
`plain`. The feed can publish releases and advisories, mark exploitation
and yank a release. For example, a feed request to `POST /yanks` can use
`{"ecosystem":"heron","package":"libz","version":"2.0","day":9}`.
The answer uses the original release spelling. Yanks rule out new plans
for that target while scans can still report it. Ops or the owning team
can send `{"deployment_id":"d1","from":12,"until":15,"day":10}` to
`POST /freezes`. Both endpoints of the interval are included.

Only scans replace installed packages. Ops can request `POST /plans` with
`day` and `slots`, then the scanner reports what teams actually installed.
Use `GET /summary` and `GET /exposures?ecosystem=heron&limit=50` to inspect
the result. The exposure cursor is the last deployment ID and advisory
ID joined by a slash in `after`.

Restart the same container with `docker restart exposure-2`. Its database is
`/state/exposure.sqlite3`. To keep state when replacing the container, mount
a volume at `/state` on the first run. Locally, `python -B server.py` uses
port 8080 and a database in the current directory unless `PORT` and
`EXPOSURE_DB` are set. Use one process per database.

The server serializes state changes and records each command in SQLite
WAL mode with full synchronization before replying. A reset or validated
import replaces the history in one transaction. `GET /_test/export` returns
the portable archive. An import accepts this service's exports and the
frozen stage 1 service's exports. Earlier packages become plain. A boundary
in the history preserves the old response shape for prior retries, including
completed plans and scans. A restart or a second transfer preserves that
boundary. The archive checksum detects corruption and does not authenticate
its source.

## Scheduling

Versions are ordered within each ecosystem. The planner sweeps each
advisory's merged ranges over the ordered releases and tracks the intersection
of advisories across newer, unyanked targets. This finds even a one-release
gap that closes an exposure. A scan can use a different spelling from the
release. Plans always emit the release's spelling.

The policy estimates loss through the next unfrozen maintenance window,
up to seven days. It considers the risk removed, retained and introduced
by each destination. Retained exposures keep their deadlines. Exploited
advisories count tenfold. The estimate for a currently unexploited advisory
uses one plus its likelihood divided by 1,000. When capacity is scarce,
the ranking puts more weight on loss per day. This forecast affects only
the plan. Summary risk always uses the exact current weights.

For plain packages each installation competes separately. For the other
ecosystems, a destination competes on the combined savings across all
eligible deployments. Each additional slot earns only its improvement over
destinations already chosen. A deployment can move to a better choice
without receiving a second upgrade of the same package. If all preferred
targets fit, the planner can assign them directly. When the remaining
fixes raise projected risk, it first looks for preventive work that adds
no known exposure, then fills capacity while another fix is possible.

Different releases with the same known advisory set are interchangeable
for current risk. The planner normally favors the newest. On lines where
most advisories spare the earliest release it can select a smaller jump
that keeps exactly the same advisory set and remains newer than every
installation sharing that slot. Future releases, team deployments, exploit
flags and capacity are unknown. The greedy choice cannot guarantee a
globally optimal quarter.

## Verification

The standard-library checks use temporary databases, generated fleets and
loopback servers. Run them from this directory with Python 3.12.

```sh
python -B -m unittest discover -v
python -B comparison.py --start 6 --seeds 3
python -B check_limits.py --weekly
python -B check_limits.py --weekly --pooled
python -B check_limits.py --contested
python -B check_limits.py --days 180 --pooled
```

The comparison applies each plan through scans and sums the resulting
daily risk on matched synthetic quarters. It compares the published
starting policy, immediate risk reduction, preventive updates, newest
ties and the service. These scenarios measure tradeoffs on generated data.

The weekly checks put 300 deployments and 9,000 installations into the same
window with 3,000 releases and 600 advisories. They cover distinct and
identical installations, including 180,000 overdue exploited exposures.
The contested check varies the shared budget from 8 to 150 slots.
The multi-day check also verifies import, restart, sampled replies and
archive equality. It can take several minutes. These timings measure the
application and local database work without HTTP transport.

When Playwright and its Chromium headless shell are already available,
set `PLAYWRIGHT_BROWSERS_PATH` to the browser installation and run these commands.

```sh
python -B check_dashboard.py
python -B -m unittest test_gauge_dashboard -v
```

These optional checks use fresh, isolated browser contexts against a
temporary loopback instance. They cover token rejection, keyboard access,
filters, exact visible rows, refresh, delayed responses, small screens
and same-origin requests. Browser tools are unnecessary for the image.
