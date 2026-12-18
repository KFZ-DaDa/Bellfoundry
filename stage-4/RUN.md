# Exposure · stage 4

## Start the service

From this directory, build the image and start the API and dashboard together.

```sh
docker build -t exposure:stage-4 . && docker run --name exposure-4 -e PORT=8080 -p 127.0.0.1:8080:8080 --cpus=2 --memory=3g exposure:stage-4
```

In Windows PowerShell use these lines.

```powershell
docker build -t exposure:stage-4 .
if ($LASTEXITCODE -eq 0) {
    docker run --name exposure-4 -e PORT=8080 -p 127.0.0.1:8080:8080 --cpus=2 --memory=3g exposure:stage-4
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

For an empty local instance, a minimal reset body looks like this. Replace
all four token placeholders with distinct private values before use.
Reset erases the current fleet and retry history.

```json
{
  "teams": [{"team_id": "t1", "token": "<team token>"}],
  "deployments": [
    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}
  ],
  "feed_token": "<feed token>",
  "scanner_token": "<scanner token>",
  "ops_token": "<operations token>"
}
```

Open [Fleet overview](http://127.0.0.1:8080/dashboard) and enter the ops
token. The page uses only its own origin. The five totals cover the fleet.
The ecosystem filter applies to the first 50 matching exposure rows.
Use the day button beside the title to choose a historical day. Leave
**Known by day** empty to include later corrections or enter a second
day to restrict the view to what was known then. Choose **Latest** to
resume live reads. Refresh keeps both day selections, filter and token.
Expand a package’s **Via** line to see multiple top-level packages.
Accepted exposures display their last covered day below the state.
An unavailable day leaves the previous view labeled with its original day.
Lock fleet clears the display and token. Loss of access clears all fleet
data. The page uses no browser storage.

The dashboard sends ordinary tokens directly as Bearer credentials. When
the browser would trim or reject a token, it sends the percent-encoded
UTF-8 bytes with an explicit `X-Exposure-Token-Encoding: percent-utf8`
header. Without this marker the server treats percent signs literally.
Pasted line breaks appear as ␍ and ␊ when revealing the token.

## API and state

Use `Authorization: Bearer <token>` on protected routes. Each protected write
requires an `Idempotency-Key` and a JSON body with a nonnegative integer
`day`. A successful write advances the fleet clock to the greater of the
previous day and its own day. Only scans may arrive out of order.
After identity, authorization, path and body validation, keys bind to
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

### Advisory changes and accepted risk

A feed caller can update an advisory using the following requests. The
examples assume an existing advisory named `a` published no later than day 5.

```text
POST /advisories/a/amendments   {"day":8,"severity":95}
POST /advisories/a/exploited    {"day":10,"since":5}
POST /advisories/a/withdrawal   {"day":13}
```

An amendment can replace severity, ranges or both. Range bounds use the
advisory’s original ecosystem. Changes take effect in request order on
their day. Revising severity changes the deadline of every continuing
exposure without moving its opening. A withdrawal closes all matches and
prevents any more changes. The advisory still has a readable record,
including `amended_day` and `withdrawn_day`. A flag without `since` uses
its own day. An earlier `since` changes historical exploitation and
weights from that day, subject to the knowledge cutoff below.

Ops or the owning team can accept the risk of a currently open pair.

```text
POST /acceptances   {"deployment_id":"d1","advisory_id":"a","day":10,"until":12}
```

This covers days 10 through 12 inclusive, even if the same pair closes
and reopens. The row’s `accepted_until` is the latest end of any covering
interval or null. Accepted rows remain in open and exploited counts.
They contribute zero risk, cannot be overdue and never require a slot on
that day. Their deadlines still apply after the acceptance expires.

### Dependencies and scans

A release may name up to ten distinct other packages in its own ecosystem.
Use `POST /releases` with the feed identity. For example, this client
requires a version of `parser` from 1.2.0 up to, but excluding, 2.0.0.

```json
{
  "day": 3, "ecosystem": "wren", "package": "api", "version": "2.1.0",
  "requires": [
    {"package": "parser", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}
  ]
}
```

Use null for an open bound. Both bound fields are required. New release
receipts always include `requires`, defaulting to `[]`. A dependency can
be released later.

Only a scan replaces the installed packages. A scan can report a broken
installation. The `via` list for each exposure names the top-level packages
that reach it by following declared edges between installed packages,
even if a version is incompatible. A top-level package reaches itself.
An isolated cycle has no roots, so its list is empty.

Ops can request `POST /plans` with `day` and `slots`. Apply each deployment’s
upgrades together. Only report an actual change. If an upgrade fails,
the plan alone has no effect on the installation. The next plan uses
the latest scan again. Submit the entire resulting installation to
`POST /deployments/{deployment_id}/scans` as the scanner.

Scans can be up to 14 days behind the highest accepted day, inclusive,
subject to the stage 3 import limit below. A backfill replaces the
installation only until the next scan in effective order. A scan on
the same day follows previously accepted events on that day. The
response shows the current deployment, including its highest scan day.
A retry returns that exact reply even after a subsequent correction.

### Reading an earlier day

Use `GET /summary?as_of=12`, `GET /deployments/d1?as_of=12` or
`GET /exposures?ecosystem=wren&limit=50&as_of=12`. Specify an integer
from zero through the highest accepted day, subject to the stage 2 cutoff
below. Requests always use current credentials and team access.

For the next page, keep the same day and filters and set `after` to the last
deployment ID and advisory ID joined by a slash. Without a day, reads use
the current fleet. New writes on the current day can still change that day.

To reproduce an earlier report, add `known` to a dated summary or exposure
query, for example `GET /summary?as_of=8&known=10`. The cutoff must be at
least the requested day and at most the current fleet day. It includes
requests up to the first accepted write dated after the cutoff. A day 8
scan received while the fleet clock reads 11 affects `as_of=8` and
`as_of=8&known=11` but leaves `as_of=8&known=10` unchanged. Deployment
queries support `as_of` only.

The journal keeps the original request order. The read index stores
each day’s final exposure set and the matches that opened or reopened
during that day. A backfill rebuilds the affected interval, preserving
the old view for queries with earlier knowledge cutoffs. Summary
calculations use the severity and criticality for the requested day,
the flag’s effective and reporting days, and each acceptance interval.

## Persistence and upgrades

Restart the same container with `docker restart exposure-4`. Its database is
`/state/exposure.sqlite3`. To retain state across container replacements,
mount a volume at `/state` on the first run. Locally, `python -B server.py`
uses loopback, port 8080 and the current directory. Override these with
`EXPOSURE_BIND`, `PORT` and `EXPOSURE_DB`. The image listens on all container
interfaces. Use one process per database.

The server serializes state changes. It commits each command to SQLite in
WAL mode with full synchronization before replying. A reset or validated
import replaces the history in one transaction. Recovery rebuilds the index
and rechecks stored plans at their original point in time. For each
successful acceptance, it verifies the deployment, caller, advisory,
exposure and dates before restoring the interval. The service reconstructs
the original reply from that request, even after a renewal or withdrawal.
Repeated rollout selections share their stored targets. Recovery rechecks
each plan against the actual scans, windows, freezes, releases, dependency
rules, accepted risks and slot budget at that point.

To migrate from stage 3, 2 or 1, call `GET /_test/export` on the old
service. Post that JSON to `/_test/import` on the new service with a fresh
database. Check for HTTP 204 before switching traffic. The archive checksum
detects corruption and does not authenticate its source.

A stage 3 transfer preserves requirements, earlier readings and plans.
The imported advisories have no amendments or withdrawals, and there
are no acceptances. The highest accepted day in the transfer sets a
floor for both `known` and new scan dates. For example, after importing
a day 19 transfer, `as_of=13&known=19` can read day 13 but
`as_of=13&known=18` is invalid. A fresh scan for day 18 is stale.

Direct imports from stage 2 and stage 1 have no release dependencies.
The former retain ecosystems and set an `as_of` floor at the transfer
day. Stage 1 packages use `plain` and retain their full history. Chained
upgrades keep any earlier stage 2 floor. Every transfer and restart
preserves the status and body of completed writes, including refusals
and replies using earlier advisory, release or scan schemas. Reimporting
a stage 4 export keeps all original cutoffs without advancing them.

## Scheduling

The planner orders versions within each ecosystem and compares advisory
ranges using that order. Scans retain the scanner’s spelling. Plans use
the release spelling and exclude yanked releases and frozen deployments.

The scheduler estimates loss through the next unfrozen maintenance window,
up to seven days. It considers the risk removed, retained and introduced by
each destination. Retained exposures keep their deadlines. Exploitation
counts tenfold. The forecast for an unflagged advisory starts at one
plus its likelihood divided by 1,000. When exploit reports arrive late,
the planner increases the likelihood term up to threefold. It counts
each report day and up to seven preceding exploit days. It divides
that total by the number of flags plus two and adds up to two whole
units to the likelihood coefficient. With only prompt reports it stays
at one. Days covered by an acceptance
contribute no loss, including when a destination would reopen a covered
pair. A change to severity, ranges or withdrawal invalidates the affected
price and feasibility calculations. When capacity is scarce the ranking
puts more weight on loss per day. If an acceptance will lapse before a
deployment’s next available window, spare capacity can fund a compatible
move to a clean release. This never displaces a required upgrade.
Summary risk always uses exact weights.

For plain packages each installation costs one slot. Otherwise all
deployments upgrading a package to the same version share one slot.
When at most 2,048 combinations need checking, the scheduler can compare
entire plans, including the impact of filling slots that raise risk.
For independent packages, bids measure the additional risk removed by a
destination after accounting for other choices already funded.

With dependencies, the planner checks incoming and outgoing requirements
on the final versions of all upgraded packages. It can move a client and a
library together and leave an unrelated broken edge alone. For small
choice sets it enumerates complete plans. For larger sets it first checks
the independent choices. If these conflict, it ranks compatible groups
and accounts for shared destinations. A separate feasibility search checks
whether remaining capacity could close another exposure, including fixes
that no single upgrade can start.

Ranking uses bounded search on large sets of alternatives. Future releases,
independent deployments, exploitation and capacity are unknown. There is no
guarantee of globally minimal loss. Worst-case dependency search can grow
exponentially with the number of interacting packages.

## Verification

The standard-library checks use temporary databases, generated fleets and
loopback servers. Run them from this directory with Python 3.12.

```sh
python -B -m unittest discover -v
python -B comparison.py --start 6 --seeds 3
python -B comparison.py --acceptances
python -B comparison.py --scenario revisions --scenario failures --scenario acceptances --scenario late --start 14 --seeds 3 --variants
python -B check_limits.py --weekly
python -B check_limits.py --weekly --pooled
python -B check_limits.py --contested
python -B check_limits.py --linked 1
python -B check_limits.py --dense --days 180
python -B check_limits.py --days 180 --pooled
python -B check_recovery.py --days 180 --sites 300
python -B check_recovery.py --days 180 --sites 300 --revisions
python -B check_recovery.py --days 180 --sites 300 --revisions --acceptances
python -B check_history.py --days 180
python -B check_history.py --days 180 --late
python -B check_history.py --parallel
python -B test_gauge_scale.py
python -B test_gauge_backfill.py --days 180 --cpu
```

The comparison applies each plan through scans and sums daily risk on
matched synthetic quarters. It compares the published starting policy,
immediate risk reduction and the service. Add `--variants` for preventive
updates and newest ties. Use `--forecast` to compare conservative,
expiry-aware, high-likelihood and two adaptive forecasts. The revision
scenarios include combinations of late exploitation flags, scan backfills,
failed rollouts, acceptances, withdrawals and amendments. They compute loss from dated summaries after
all scheduled corrections arrive. External events and failed deployment
draws are matched across policies. The actual open pairs can differ.
To focus on cases with dependencies, add
`--scenario clients --scenario cycles --scenario mixed`. Run
`python -B test_gauge_bundles.py` for an independent one-day comparison
against exhaustive enumeration on small fleets. The `--acceptances`
benchmark measures the scheduler alone with 0 to 180,000 accepted pairs,
including the next window after expiry. It checks the slots used and
each resulting installation. These are generated data.

The weekly checks put 300 deployments and 9,000 installations into the same
window with 3,000 releases and 600 advisories. They cover distinct and
identical installations, including 180,000 overdue exploited exposures.
The contested check varies the shared budget from 8 to 150 slots.
The linked check starts with inconsistent versions around a dependency
cycle and compares 29 slots with 30. Pass up to 300 deployments to
`--linked` to exercise shared slots across the fleet. The dense check
requests 180 full rollouts against unchanged scans with ten requirements
per release. It then restores and compares the entire archive.

The multi-day planning check verifies import, restart, sampled replies and
archive equality. The separate recovery benchmark builds a valid dense
archive directly to isolate the time spent importing it. It checks exact
re-export, dated summaries and scan replies. Add `--revisions` to amend
a range, accept risk and backfill an earlier scan each day. It reports
both wall and CPU time with in-memory SQLite. Add `--acceptances` to start
with all 180,000 pairs covered and check 4,500 acceptance retries alongside
the original scan replies. Use the multi-day planning check to include the
complete write path, spelling aliases, a disk-backed import and a restart.

The history check compares saved end-of-day responses
with dated reads in shuffled order, before and after import and restart.
Add `--late` to include corrections, revisions and prior knowledge.
The longer checks can take several minutes. These checks include application
and local database work. The parallel and scale checks also measure
loopback HTTP with in-memory SQLite. The parallel check sends batches of 50 historical
reads with up to 29 roots per exposure. The scale check rotates installed
versions around a cycle and checks earlier plan receipts after import.
The backfill check delays every scan by fourteen days and compares
summaries and pages with a separate calculation after disk-backed HTTP
import and restart. Its `--cpu` option also times a separate in-memory
import.

When Playwright and its Chromium headless shell are already available,
set `PLAYWRIGHT_BROWSERS_PATH` to the browser installation and run these commands.

```sh
python -B check_dashboard.py
python -B -m unittest test_gauge_dashboard -v
```

These optional checks use fresh, isolated browser contexts against a
temporary loopback instance. They cover token rejection, keyboard access,
filters, historical knowledge, accepted risk, dependency names, exact visible rows,
refresh, delayed responses, small screens and same-origin requests.
Browser tools are unnecessary for the image.
