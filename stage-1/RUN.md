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

The planner evaluates released versions in numeric order. A sweep of merged
range endpoints accounts for overlapping ranges once per advisory. Each
candidate is scored on all the exposures that would remain or open, including
the original deadlines of exposures that stay open. The score uses integer
arithmetic. It estimates risk until the next window, with extra weight for
likelihood before exploitation and for long queues of eligible upgrades.
The estimates affect ranking only. Summary risk uses the exact §11 weights.

Run the following checks from this directory with Python 3.12. The tests use
temporary databases and loopback HTTP. No running service is needed.

```sh
python -B -m unittest discover -v
python -B comparison.py --seeds 3
```

The comparison applies each day's plan through scans and sums the resulting
daily loss. It compares §14, an immediate net-risk policy and the service on
the same deterministic synthetic quarters. The scenarios vary capacity,
publication bursts, overlapping risks and the reliability of likelihood
estimates. They measure policy tradeoffs on generated inputs. Future
publications, scans, exploitation and available slots are unknown to the
planner, so a lower loss on every possible quarter cannot be guaranteed.
