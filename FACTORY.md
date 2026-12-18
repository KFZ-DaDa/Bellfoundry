# Running Bellfoundry

On day eight of one of Gauge's cases, exporting and restoring a database changed a reported risk of **2,250 to 450**. Nothing had been patched. The detail view still marked the exposure overdue. The summary had quietly lost its fivefold overdue multiplier.

This is the kind of error the third seat is for. A read that returns the right row, a process that restarts, and a successful HTTP status can all coexist with a wrong decision. Gauge compared two views of the same fact before and after a state transition. The discrepancy was visible before the first integrated release.

## The operating agreement

| Seat | Owns | Hands over | Can block on |
|---|---|---|---|
| [Foreman](mandates/foreman.md) | Part of the service, integration and the release decision | A complete assignment, interfaces and file boundaries, then a clean candidate with a full Git hash | Missing work, unresolved check or unreviewed change |
| [Smith](mandates/smith.md) | A separate part of the service | Targeted commits, local checks, assumptions and a remaining risk | A broken interface or a falsified assumption |
| [Gauge](mandates/gauge.md) | Independent tests and the shared acceptance run | A reproducible objection or a verdict on a specific revision | Any discrepancy between the brief, the running system and the evidence |

Foreman and Smith can implement in parallel because the assignment names paths. They commit only their paths, in a shared checkout. Gauge owns its own tests. That division gives an independent witness a place to put a counterexample without quietly correcting the code it is checking. Only Gauge queues the expensive container checks. A further change requires a new review.

The complete problem travels in the room. Foreman sends the brief and specification with each assignment, splitting a long message into numbered parts when necessary. The three standing mandates contain the working method. To reuse them on a different product, change the dispatched brief, repository path and acceptance command. The mandates stay the same.

## Build a separate factory

Use a fresh account profile with Band Desktop and CLI 0.6.3, Git, Node.js, Python 3.12 or later, and an authorized Codex CLI. Our scored seats used the Codex app server, **gpt-6.3-astra** with **persistent** effort, through a subscription. The reference commands target Windows PowerShell. We ran the event harness on Linux under WSL2 with Python 3.14.4. The service images use Python 3.12. For a different job, substitute your own tests for the event runner.

1. Choose an empty working location outside this checkout. Keep the operator tools, the event kit, the seat workspace and the **new, empty** result repository distinct. Choose a workspace that has no inherited project instructions. Use an account handle you are comfortable publishing. Tool output and local paths can appear verbatim in a Band download.
2. Install Band from the vendor. Sign in with `band init` in the selected profile and confirm it with `band whoami`. Install Codex CLI 0.178.0, sign in and confirm `codex login status`. Use `band provider executable select codex <absolute-path-to-codex.exe>` with the executable for your architecture. Start Band from a clean environment with a usable Python, Git and Node on PATH. Keep unrelated credentials, editor IPC settings and session variables out of the daemon's environment.
3. In a shell at the root of this submission, prepare the following layout. Substitute a real local path and your own handle.

```powershell
$base = 'D:\\BuildLab'
$owner = 'your-handle'
$work = Join-Path $base 'studio'
$result = Join-Path $work 'workshop'
New-Item -ItemType Directory -Force -Path $work, "$base\\local", "$work\\evidence\\queue"
git init -b main $result
git -C $result config core.autocrlf false
Copy-Item -LiteralPath .\\mandates -Destination $work -Recurse
Copy-Item -LiteralPath .\\factory\\verify.cjs -Destination $work
Copy-Item -LiteralPath .\\factory\\bench.py -Destination $base
git clone https://github.com/band-ai/starfield-buildathon-2026.git "$base\\kit"
git -C "$base\\kit" checkout --detach eaa253c6a54a2c5bb65bc094519f5508f76f1979
python .\\factory\\stand.py $work --mandates "$work\\mandates" --owner $owner --check
```

The [setup helper](factory/stand.py) prints all commands without executing them if called without a mode. `--check` checks the headers and the local CLI's available switches. A separate `--probe` asks the provider to start a dry run. Band excludes linked instruction files from this probe. Check the actual linked files independently. With a fresh profile and the paths verified, use `--create` to register the seats. This step changes the Band profile. No mode dispatches a job.

```powershell
python .\\factory\\stand.py $work --mandates "$work\\mandates" --owner $owner --create
band preflight
band agent instructions show --as "$owner/foreman"
band agent instructions show --as "$owner/smith"
band agent instructions show --as "$owner/gauge"
```

The helper spells out the runtime and permissions. Seats have workspace write access, no approval pauses, no web search, no skills from the library and no nested agents. The model runtime skips memory generation and use. Chats are restricted to the seat's own rooms. Foreman can restore a missing agent. The other seats cannot change membership. Ordinary room tools carry the conversation. Each role uses a separate Git author and a non-deliverable address under `example.invalid`.

For long Windows builds, set the idle lifetime in the environment that starts your dedicated Band daemon. We observed idle shutdown failures at the default ten minutes. In a new PowerShell session for the build, set `$env:JAM_OWNED_RUNTIME_IDLE_SECS = '14400'` before starting the daemon with `band daemon run`. For local browser tests, use a separate test installation outside the result directory. Set `$env:PLAYWRIGHT_BROWSERS_PATH` to its browser path before installing and before starting the daemon. We used Python Playwright 1.63.0 and `python -m playwright install --only-shell chromium`. Give the seats the absolute interpreter and test-browser paths. Keep personal browser profiles out of the workspace.

## Connect an acceptance runner

The two small files in `factory/` implement our local queue. Copy them as above before the first rehearsal. For this event, set up the organizer's [harness](https://github.com/band-ai/starfield-buildathon-2026/blob/eaa253c6a54a2c5bb65bc094519f5508f76f1979/docs/participant-guide.md) in the Ubuntu distribution, from the kit directory. The Windows runner expects the Ubuntu distribution name and Python path used in our build. Adapt `PORTABLE` and the WSL distribution name in your operator copy of `bench.py` if needed. Keep the kit revision pinned.

```sh
python3 -c "import sys; assert sys.version_info[:2] >= (3, 12)"
python3 -m venv "$HOME/.venvs/df2026"
. "$HOME/.venvs/df2026/bin/activate"
python -m pip install -r harness/requirements.txt
python -m playwright install --with-deps chromium
docker info
python -m harness --help
```

Start `python "$base\\bench.py"` under Windows in its own shell and keep WSL and Docker available. A reviewer at the workspace root can now run `node verify.cjs TRACK STAGE COMMIT`. Finish the worker by creating an empty `local/bench.finish` in the operator folder. Start the next run with a fresh operator folder.

- The request carries only the track, stage and full revision. The worker rejects unknown values, dirty worktrees and stale hashes. It reads regular files from Git objects into a fresh directory and calls the unmodified isolated harness. A result belongs to the requested revision, even if a new commit arrives while it is running.
- The ticket ID points to `evidence/queue/ID.result`. Check that file after a client timeout. The raw harness report and log remain in a distinct evidence directory per run. This avoids duplicate jobs after a slow build and lets a reviewer refer to the actual failing log.
- The reference worker supports the first toy stage in `studio/pilot` and the main track in `studio/workshop`. It is a convenience for a single trusted local machine. Keep it away from untrusted repositories, remote users and shared execution infrastructure. Building a submission runs its Dockerfile.

## Dispatch protocol

### Open one room

The commands below are for the operator of a **fresh** factory. The first block creates a room, adds the signed-in operator and shows the roster. It does not send work. Use separate rooms for practice and each delivery.

```powershell
$self = band whoami --json | ConvertFrom-Json
if ($self.handle.TrimStart('@') -ne $owner) { throw 'Wrong Band profile' }
$lead = "$owner/foreman"
$room = (band chat new --as $lead --with "$owner/smith" --with "$owner/gauge").Trim()
if ($LASTEXITCODE -ne 0 -or $room -notmatch '^[a-f0-9-]{36}$') { throw 'Check room creation' }
band chat add --as $lead $room $self.id
band room participants $room
band room messages $room --type text
```

Check that there are three agents and one operator with no previous text. Save the room ID and the original mandate hashes outside the result repository. For the look of a real assignment, this **read-only** example prints the operator’s sole message in room 2.

```powershell
$log = Get-Content -Raw -Encoding utf8 .\room-2.json | ConvertFrom-Json
$log.messages | Where-Object { $_.senderType -eq 'User' -and $_.messageType -eq 'text' } |
    Select-Object -ExpandProperty content
```

### Reuse the process on another project

Write your own `$base\brief.txt` in UTF-8. The first line addresses your lead by handle. Give the lead **one** current brief, with an accessible specification, allowed repository and file boundary, environment, acceptance command and a stop condition. Include the following operating rules. Replace the product, paths, authors and checks for the new job. Never send another room’s embedded mention IDs.

> Assign disjoint work to the two implementers. Send both peers the full current task and specification in the room. Use numbered parts if needed. Address the next owner. Report a clean revision and reproducible evidence. Have the independent reviewer test that exact revision and send any failure to its owner. Return the turn to Band while waiting for a teammate. Before the final report, verify the latest decision refers to the latest revision. State the revision, checks, outcome and residual limits. Stop there.

After rehearsal and a roster check, the next block sends the actual task once. Supply the lead’s agent ID from the roster. A timeout is a reason to inspect the room before doing anything else.

```powershell
$leadId = Read-Host 'Foreman agent ID from this room'
$brief = Get-Content -LiteralPath "$base\brief.txt" -Encoding utf8 -Raw
if ($leadId -notmatch '^[a-f0-9-]{36}$' -or -not $brief.StartsWith("@$lead ")) { throw 'Check lead and brief' }
$prior = band room messages $room --type text
if ($LASTEXITCODE -ne 0 -or $prior -match '\[text\]') { throw 'Inspect existing room' }
band room send $room $brief --mention $leadId
```

### Review a delivery

Rehearse with a different repository and room. Confirm a two-way addressed exchange, all three author identities, a real write and commit in the sandbox, a failed check, and a passing isolated run. Check the **effective** model and effort of each practice session. Leave the judged result repository empty.

1. Create a new room with the three seats and the operator. Inspect the actual participants. Use a fresh thread for each seat. Give Foreman a single task, including the current specification path, the output location, the coordination rules and the one permitted acceptance command. The first user message in each download preserves the exact wording.
2. From dispatch to the coordinator's final report, leave the room alone. Each implementer posts a revision and evidence. The reviewer can object before integration, then checks the actual candidate. An objection should state the observed and expected results, where they disagree, the relevant inputs and a revision or file digest. The owner fixes it. Gauge tests the new revision.
3. Read the final report. Inspect Git status, the release hash and any earlier stage tree IDs. Preserve history, including intermediate errors. Seal each tree before the next specification enters a room. A blocked delivery needs a recorded outcome. A repeat of the task would be a new run.

For the event, use the kickoff kit's current brief one stage at a time. A new room starts with the previous output frozen. Foreman copies the last delivery into the new folder and widens only that copy. The operator doesn't carry a design, a hint, a future requirement or a review decision between rooms.

There are two common reasons a handoff looks lost. Look for an active turn and pending addressed messages before assuming a crash. A busy seat can finish its available work and return control to Band so the next item can start. An idle process can also be stuck shutting down. Check the room binding and provider session ID, then the daemon log. Use the runtime's own recovery controls for a failed worker. Never send a second task, answer the reviewer, or acknowledge an item for a seat. If the team cannot continue, preserve the blocker, its evidence and the elapsed time.

## What rehearsal changed

The initial setup could open a room but failed to start a usable provider in the Windows sandbox. The packaged executable expected a parent application's provisioning service. We selected the standalone CLI and tested file creation, Git and the interpreter from the restricted workspace. Band room tools allowed the seats to coordinate without a shell command reaching a private daemon.

The toy counter then passed all eight public checks in isolation. Yet the runtime recorded a lower effort than the template indicated. We added the explicit `model_reasoning_effort=persistent` launch setting and checked a new practice thread for each seat. The scored run used a fresh checkout and fresh room threads. No rehearsal code entered the result.

## Which results changed the work?

### The missing penalty

In [room 1](room-1.json), find Gauge's message at **16:11:51 UTC** on December 17. One deployment reported an affected version on days 0 and 2. It was due on day 7. By day 8, multiplying severity 90 by criticality 5 should give 450 before the overdue factor, or 2,250 after it. After a reload, the summary counted no overdue exposure but the detailed exposure still had the correct day 0 opening. That distinction narrowed the search to reconstituting the summary.

With the [test driver](stage-1/test_contract.py) at `097d820`, Gauge reported seven of eight checks passing against the in-progress service. Smith independently reproduced the smaller case, then added a way to restore the original opening day and the deadline totals together in `34bd514`. Foreman connected it to the reverse traversal of scan history. Smith reported that the day-eight case kept 2,250 and compared live with restored views over 620 events and 12 restores. Gauge independently reran the HTTP checks. This is why a release needs both a domain check and a test through the running service.

### A plan can be correct and still be too late

In the same room, compare Gauge's **16:09:34** and **16:16:00 UTC** messages. On a local, pre-release workload, 300 deployments shared a version. The catalog held 3,000 releases and 600 advisories. The reviewer applied the single proposed upgrade by scan each day for 90 days. The two builds ran on the same host. These figures describe that diagnostic case, separate from the official suites.

| Measurement | First build | After review |
|---|---:|---:|
| Median plan time | 2.357 s | 0.083 s |
| Maximum plan time | 3.495 s | 0.137 s |
| Import the exported state | Timed out at 120 s | 1.133 s, summary matched |

The initial plan repeated work for deployments in the same state. Reconstructing history also repeated work already reflected in a recorded result. Reusing the computation and reconstructing open intervals directly helped. Then Gauge varied the installed versions across the fleet. With one version per deployment, the slowest of three plans took 2.078 seconds. The first improvement depended on repetition in the input.

The release decision had a second trap. At `724f0ff`, the 180-day scale driver completed 93,171 operations with a slowest plan of 630 ms inside the process. Foreman then aligned all 300 deployments on one weekly window, filled 30 packages with 100 releases apiece and asked for 1,000 slots. The same build took 2.12–2.60 seconds. Gauge explicitly declined to certify that build on the strength of tests of an older one.

Foreman reopened planning, used bounds to avoid scoring pairs that could not win and packed independent score fields for the expensive comparisons. On revision `cd8fa13`, three calls on that crowded window took 575, 570 and 502 ms. All 1,000 selections were legal and distinct. The team's [scale driver](stage-1/check_limits.py) has a `--weekly` option. These timings exclude HTTP and depend on the host. The separate isolated check on the same revision passed all eight public tests.

### Who could stop a release?

Gauge could. The first eight passing checks did not settle a stricter question about the time limit. In the 17:44:57 UTC report, Gauge described a case with many equally good upgrades. Even with precomputed bounds, too many choices stayed in contention. On `cd8fa13` those HTTP requests took 1.448–1.503 seconds. The 93,171-operation import took 10.147 seconds, just above its ten-second limit.

At `a74320d`, Foreman changed persistence and reduced pauses during recovery. Gauge measured 8.089 seconds for the same import and recovered the expected state. All 39 local tests, 455 independent planning checks and eight public checks passed. But six tied requests for 1,000 upgrades still took 1.356–1.564 seconds on Windows. At 18:03:10 UTC, Gauge supplied a compact reproduction and withheld approval of that revision. The one-second target applies to each plan. A low median cannot make a slow request disappear.

For that reproduction, give 300 deployments criticality five, a weekly window on day zero and the same starting version of each of 30 packages. Give each package 100 releases. Its 20 advisories each spare a different single release. On day 14 there are many equivalent choices per package and deployment. Find the precise input in the [session](room-1.json) by searching for `1.356`. These are synthetic diagnostic timings on the build host, separate from the organizer's measurements.

At 18:30:43 Foreman reported the same failure independently. Three requests took 1.581, 1.595 and 1.697 seconds. Commit `011e9fe` reused scores across equivalent upgrade choices and installations, and added a test for the exact order of all 1,000 upgrades. On the clean commit, Foreman measured a maximum of 0.256 seconds in the HTTP reproduction. A separate 180-day run took 9.360 seconds to import. The margin on that import was still small.

**A decision changed at 19:07:53 UTC.** Gauge's isolated check still passed all eight tests. The difference was in the independent evidence for `011e9fe`. Across six plans after fresh imports, the identical installations took 222, 228 and 224 ms. With staggered scans they took 299, 318 and 281 ms. Each plan matched the expected 1,000 upgrades and the risk total of 4,500,000,000. Gauge counted 41 local tests and 1,050 independent plan checks. Import took 8.561 seconds in the 180-day run. Only then did Gauge approve the candidate. The earlier failure, the repair and the independent acceptance remain separate events in the reading list.

### A handoff that arrived late

Band 0.6.3 on Windows stopped idle room workers after ten minutes. It logged a shutdown followed by repeated 30-second teardown failures. A new handoff reached the inbox while its worker was unavailable. A quiet room and a clean Git tree were insufficient evidence for release.

The operator checked each affected room binding, retired two stalled Gauge app-server processes after shutdown failures and used Band's restart control for the inactive Smith session. Band resumed the original provider threads. The room shows Gauge resuming at 17:04 and again at 17:18 UTC on December 17, and Smith at 17:09. Foreman sent the follow-ups. The operator supplied no new message, answer or verdict, performed no acknowledgement for a seat and changed no service files. At 17:30:51 Gauge confirmed receipt of the replacement handoff. All elapsed time inside the room counts.

The idle shutdown also stalled Smith's provider. The operator retired the stopped session's remaining process and Band resumed the same thread at 17:39. A second delay had a different cause. Band queued reports while Foreman was busy. Over twenty addressed items were pending even after the reviewer had sent a verdict. This made revision IDs essential. An old failing result could arrive after the corresponding repair, or a late approval could refer to a different tree.

The same idle teardown problem recurred for Gauge at 18:16 and 18:47. After the stopped workers were removed, Band resumed the original Gauge thread at 18:36 and 18:52. The original reports and the delay are both included.

Between rooms the operator stopped the dedicated daemon and removed its three remaining app-server processes after it exited. The next daemon used a four-hour idle lifetime. The new dispatch included a process reminder to return control when waiting solely on a teammate, combine related reports, and check whether an incoming revision was still current. The role files stayed byte-for-byte identical. Gauge found that the Python virtual environment's launcher was inaccessible inside the sandbox. The seat independently loaded the test package from the worker interpreter.

### A clean run after delivery

The operator exported the first published revision from Git to a fresh Linux container with two CPUs and 3 GiB of memory. The 41 tests passed. With `python -B check_limits.py --weekly`, three varied plans took 429, 423 and 380 ms. The identical-installation plans took 135, 116 and 122 ms. These figures cover planning inside the process. Gauge's HTTP measurements above include transport.

The band's [comparison driver](stage-1/comparison.py) uses five kinds of generated workload. To avoid reporting only the cases used during development, we ran `python -B comparison.py --start 1049 --seeds 8` from this frozen folder. Here each row sums eight new 90-day runs. Lower loss is better.

| Workload | Starting policy | Minimize today's net risk | Bellfoundry |
|---|---:|---:|---:|
| Few slots | 431,528,820 | 344,727,759 | 336,926,823 |
| Publication bursts | 115,120,845 | 84,200,603 | 79,567,824 |
| Gaps in affected versions | 395,209,179 | 291,581,481 | 291,644,712 |
| Noisy likelihoods | 134,590,145 | 97,684,555 | 96,122,483 |
| Many slots | 100,517,965 | 92,309,827 | 83,848,673 |
| **Total** | **1,176,966,954** | **910,504,225** | **888,110,515** |

Aggregate loss fell **24.54%** against the starting policy and **2.46%** against the immediate net-risk policy. That second advantage reversed in the row with disjoint affected ranges. There the immediate policy lost 63,231 fewer points. This experiment uses the team's own workload generator. The public simulator results in the ledger come from a different generator and have no matching baseline in this table. Neither predicts a contest score.

### A service and its dashboard disagreed

At 20:11:22 UTC on December 17, Gauge compared the same input two ways. A direct browser read returned the fleet. Typing that value into the dashboard and pressing **Open fleet** refused access. A valid leading space was enough. Gauge blocked `f13c45c` at 20:14:36 even though that commit passed the public contract checks. The difference mattered because the dashboard could reject real operations staff and because treating two different inputs as the same identity could grant the wrong access.

Smith proposed marking encoded requests explicitly. Literal text keeps its meaning, and the service can tell when to decode. Gauge asked for a test that swapped the two identities. Smith implemented the service change at `d87f6a2`. Foreman integrated it with browser input, paste and editing at `adb6324`. At 20:45:01, Gauge reported 59 working opens, 58 successful refreshes and 59 denials with no fleet left visible, including 29 pairs checked with their roles reversed. Both the old rejection and the new approval name a specific revision in [room 2](room-2.json).

There was also a timing scare. An import took 11.052 seconds while the underlying code was changing. With a clean build of the candidate and a regenerated history of 111,780 events, the same check took 7.908 and 8.492 seconds, with matching exports. The release report records 8.427 seconds after the dashboard change. A larger or slower host workload could still exceed the ten-second import limit.

After delivery the operator reran the second release in a Python 3.12 container with no external network. Of 71 local tests, 70 ran successfully there and one skipped because the image lacks Chromium and Playwright. The two in-room runs included the browser. The operator also opened the built service separately in Edge. The [seven-machine example](factory/show.py) used one shared slot, reduced simulated fleet risk by 7,200 and left the frozen machine visible. A rejected subsequent input removed the fleet.

### How much did the second planner gain?

The lead reported 22.7% lower total loss against the starting policy on 18 synthetic quarters. We repeated the [second comparison](stage-2/comparison.py) after delivery with fresh seeds 1049 through 1056 across the six workloads, for 48 quarters of 90 days. The last column ran the released planner. All five columns use the same workloads.

| Workload | Starting policy | Net today | Preventive | Newest | Bellfoundry |
|---|---:|---:|---:|---:|---:|
| Few slots | 444,608,652 | 323,850,616 | 316,506,305 | 316,133,419 | 316,506,305 |
| Bursts | 88,021,217 | 68,087,470 | 65,738,313 | 65,827,449 | 65,744,858 |
| Gaps | 400,394,219 | 310,049,047 | 303,945,539 | 303,943,429 | 303,946,393 |
| Noisy | 119,916,510 | 82,549,897 | 80,311,704 | 80,447,038 | 80,310,846 |
| Many slots | 134,601,759 | 121,122,253 | 122,543,114 | 120,748,322 | 120,747,905 |
| Recent | 127,595,363 | 110,277,276 | 113,535,910 | 121,584,437 | 108,279,807 |
| **Total** | **1,315,137,720** | **1,015,936,559** | **1,002,580,885** | **1,008,684,094** | **995,536,114** |

The planner reduced total loss by **24.30%** versus the starting policy and **0.70%** versus the strongest competing policy in aggregate, preventive. It came first on three of six groups. The recent workload accounted for 5,256,103 of the 7,044,771 points saved over preventive. A different mix could change that result.

### A correct empty plan that arrived too late

In [room 3](room-3.json) at 21:25:41 UTC on December 17, Foreman described a chain of thirty packages where the last depends on the first. Each has a hundred candidate releases. With mismatched starting versions, proving that 29 slots could fix nothing took 2.84 seconds before HTTP. Giving the solver one more slot made the case much easier.

Gauge changed the scans on each of four days. At 21:30:42 the plans took 3.00 to 3.38 seconds. Revalidating that history on import took 12.85 seconds against a ten-second limit. A test with the same scan every day could miss the failure. Gauge committed [the varying workload](stage-3/test_gauge_scale.py). Smith carried version constraints through the cycle and shared feasibility checks across deployments. Foreman addressed the cost of revalidating stored plans.

In Smith's run of that test on `e4adb206` at 22:02:23, the four short plans took 69 to 192 milliseconds. With 30 slots all thirty exposures closed. Import took 1.008 seconds with in-memory SQLite. Gauge checked the clean build separately, including 192 small cases against their exact optima and 4,304 historical summaries. The simpler [presentation example](factory/ring.py) has just two versions per package and one advisory. It illustrates the decision boundary, so it cannot reproduce the timing failure. For that, use `python -B test_gauge_scale.py` from stage 3.

### How much did forecasting help after dependencies arrived?

The operator ran [the third release's comparison](stage-3/comparison.py) with seeds 1049 to 1052 on each of nine workloads. Each policy saw 36 synthetic quarters of 90 days. The second comparator groups upgrades by their immediate benefit. It omits the forecast of future exploitation and maintenance windows. Lower cumulative loss is better.

| Workload | Starting policy | Immediate benefit | Released planner |
|---|---:|---:|---:|
| Clients | 370,128,785 | 147,804,067 | 139,656,739 |
| Cycles | 139,351,306 | 87,919,174 | 86,568,894 |
| Mixed | 259,128,620 | 149,649,276 | 149,339,262 |
| Tight | 236,976,259 | 171,580,367 | 166,704,073 |
| Bursts | 45,764,533 | 35,242,121 | 33,997,381 |
| Gaps | 143,811,430 | 103,155,472 | 100,351,249 |
| Noisy | 52,336,880 | 34,325,602 | 32,914,957 |
| Roomy | 65,183,604 | 59,138,585 | 59,203,702 |
| Recent | 57,494,472 | 55,418,605 | 54,839,403 |
| **Total** | **1,370,175,889** | **844,233,269** | **823,575,660** |

A separate Python 3.12 container ran the third release’s unit suite. It passed 105 tests and skipped the one requiring a browser. Gauge’s browser-equipped environment ran all 106.

Total loss fell **39.89%** against the starting policy and **2.45%** against immediate benefit. Most of the gain was already present in the simpler comparator. With ample slots, immediate benefit won by 65,117 points. On two individual quarters, one roomy and one recent, even the starting policy beat the release. These outcomes measure a specific synthetic workload mix. They give no guarantee about an unseen quarter.

## Room 4 · Late reports and corrections

### Why did the same restore do more work?

The last known scan can be much older than the fleet clock. On December 17 at **23:37:56 UTC** in [room 4](room-4.json), Gauge identified 20 coverage sweeps whose results the recovery path then threw away. This happened in a profile of 9,943 writes including 6,000 late scans. The scans did not qualify for the fast path that would have used those results. Exporting both builds yielded identical bytes, so correctness checks alone did not identify the regression.

At **00:31:36 UTC** on December 18, Foreman also reported a 10.1585 s HTTP import at `9400daf` in the 180-day workload. Foreman changed replay in `35deba8`. Smith changed the handling of forward scans in `2793dcd` and retained later feed transitions. Gauge then measured **zero** unused sweeps on the same 9,943-write workload. This finding was resolved in the room. Separate work continued after it.

We tested how much the changes mattered by replaying the original [180-day probe](stage-4/test_gauge_backfill.py) on four actual Git revisions. Only the first two changes are needed to compare the versions on either side of the review. The last revision includes other changes as well. Each row covers four fresh containers, once in each position, and the script checks that the Git blob of the probe is identical throughout. Each run loaded 54,051 writes and compared 49 pairs of summaries and pages after import and another 49 after restart. All **1,568** pairs matched.

| Revision | Change under examination | Median HTTP import | Range | Median in-memory CPU |
|---|---|---:|---:|---:|
| `9400daf` | Before review changes | 409.8 ms | 397.3–431.6 ms | 408 ms |
| `35deba8` | Foreman changed replay | 350.8 ms | 344.5–361.4 ms | 350 ms |
| `2793dcd` | Smith changed scan history | 329.9 ms | 323.1–354.2 ms | 325 ms |
| `b8ce386` | Last committed tree | 331.5 ms | 319.7–338.9 ms | 311 ms |

The median fell by **19.5%** between the first and third rows. The last two HTTP ranges overlap. The absolute times in these isolated Python 3.12 Linux containers were much shorter than the earlier seat measurements on Windows, even for the earlier revision. Neither CPU load nor the runtime environment was held constant across those two sessions. Compare rows within the table. The ten-second miss remains in the original record.

Run `python -B factory/compare_recovery.py` on a local Linux Docker host in a full clone. [See all 16 runs](factory/recovery-comparison.json). The containers are limited to two CPUs and 3 GiB, with network access disabled.

### How much of the fourth planner’s gain came from looking ahead?

The fourth release's [comparison](stage-4/comparison.py) ran three policies on the same 52 synthetic quarters, four seeds per group, 90 days each. The table shows cumulative loss. Each row uses the same synthetic inputs across the three columns.

| Workload | Starting policy | Immediate benefit | Released planner |
|---|---:|---:|---:|
| Revisions | 426,419,488 | 195,938,379 | 192,099,587 |
| Acceptances | 153,590,453 | 108,038,675 | 104,717,411 |
| Failed upgrades | 165,986,500 | 117,927,075 | 114,780,386 |
| Late reports | 212,066,873 | 161,799,965 | 155,794,662 |
| Nine earlier groups combined | 1,370,175,889 | 844,233,269 | 823,575,660 |
| **Total** | **2,328,239,203** | **1,427,937,363** | **1,390,967,706** |

The measured reduction was **40.26%** against the starting policy and **2.59%** against immediate benefit. Most of the gain came from the immediate choices. Among the four new groups, late reports gained the most from looking ahead, by 6,005,303 points. The ample-budget group still slightly favored the simpler policy. On two individual quarters, the starting policy also beat the released planner.

The team's generator differs from the event simulator. [The separate simulator ledger](factory/replay.md) reports every replay, including 180-day runs of every public profile with seed 7127. These replays check the service over HTTP and audit its state. The competition score depends on held-out data and reference values known to the organizers.

### What a reviewer can reproduce

The operator also ran each stage's own unit suite with a headless Chromium installation available. The four runs passed 41, 71, 106 and 155 checks respectively, including repeated checks across versions. A separate Python 3.12 container without a browser passed 154 of the fourth stage’s tests and skipped one. The browser-equipped run used the event kit environment on Linux. Run `python -B -m unittest discover -v` from the chosen stage with `PLAYWRIGHT_BROWSERS_PATH` pointing to the installation.

In the [offline exhibit](media/room-index.html), **Replay day 8** loads measured views of one machine. Each dial setting chooses a pair of dates in [daybook.json](factory/daybook.json). The operator collected those values by calling the service, compared summary counts to detail rows, restored the database and repeated the queries. Use `python -B factory/daybook.py` to compare a fresh run to every recorded value.

## Where the fourth handoff stopped

In [room 4](room-4.json), the log ends at 01:21:51 UTC on December 18. The last commit with a matching author receipt is [1859bde](https://github.com/KFZ-DaDa/Bellfoundry/commit/1859bde90bae149f0796371948b67e384b7558ea). The allowance monitor lost its connection, stopped the dedicated daemon and left the existing Foreman task running. The daemon was restarted with the same profile and room bindings. Band could not establish whether the pending requests had already been submitted. The operator let its automatic recovery run, sent no message and did not repeat the task.

The original Foreman process committed [1fa132c](https://github.com/KFZ-DaDa/Bellfoundry/commit/1fa132c9466f51e5d3da9ee33303a54459909c2a) and [b8ce386](https://github.com/KFZ-DaDa/Bellfoundry/commit/b8ce386f19df937fcb95b0a53f4d0da9f45fedfe). Its local completion report at 02:49:42 UTC said the change still needed independent verification. **Gauge did not approve this revision.** We kept the last tree, the complete download and the two unmodified commits. Each earlier stage still has its own in-room decision.

There are three ways to inspect the boundary.

1. Run `python factory/trail.py`. Thirteen of fifteen commit summaries from the fourth stage have matching author tool results in Band. The offline index labels the other two as Git only.
2. Read `operator_cross_check` in the fourth row of [the ledger](factory/evidence.json). In the original seat session the operator matched each missing commit to a successful command output containing both its full hash and its bracketed Git summary. The ledger gives completion times and exit codes. This is a local observation. Private provider transcripts remain off the public repository.
3. Compare `review_runs` and `operator_checks` in the same row. The operator took a clean clone at the last commit and ran the pinned harness in isolated mode. The service passed 8, 12, 6 and 6 checks respectively across the four suites. This establishes what ran after the handoff stopped. Only the first three rooms contain final seat decisions.

## Time and usage

| Room | Band interval | Uncached input | Cached input | Output |
|---|---:|---:|---:|---:|
| 1 | 3:21:31 | 800,698 | 108,437,710 | 289,924 |
| 2 | 1:33:00 | 749,964 | 80,772,608 | 243,997 |
| 3 | 1:51:13 | 1,255,211 | 145,670,401 | 307,558 |
| 4 | 2:40:51 | 1,298,547 | 180,223,807 | 417,262 |
| Total | 9:26:35 | 4,104,420 | 515,104,526 | 1,258,741 |

Times are hours, minutes and seconds, rounded per row. Total time uses unrounded room intervals.

We summed elapsed time between the first and last agent events per full download. This counts waits within a room and excludes pauses between rooms. Overlapping work is counted once. The last Band interval excludes 1 h 27 min 52 s between its last event and Foreman’s local completion. From the first recorded model use through the last, 11 h 01 min elapsed, including time between rooms. The usage counters include the disconnected work. [usage.json](usage.json) counts the provider sessions for scored rooms. Preparation, practice, independent measurements and publication are outside that seat total. The subscription covered the work. The pinned harness has no unit price for this model, so we report counts without inferring a dollar value.

The project path uses non-ASCII characters. The Windows usage scanner looked for an ASCII-escaped JSON path while the provider wrote the same path literally in UTF-8. The operator selected the seat session IDs for these rooms, made temporary JSON-equivalent ASCII copies for discovery, verified equality of each decoded record and each model counter, and ran the official `python -m harness usage` over those copies. Original provider records and full Band downloads stay untouched. Private provider transcripts are outside this repository.

## Verify the handoffs

Open `media/room-index.html` from the clone. Select a room and follow a decision, or search for a revision or phrase. The horizontal axis can use sequence or elapsed time. The latter makes quiet intervals visible. A diamond is a Git commit, a dot is a Band text message and an arrow is an explicit mention. A mention records an intended recipient. It doesn't prove when the recipient read it. Each excerpt points to its zero-based position in the original JSON array.

To rebuild the index, run `python factory/lens.py --output /path/to/inspection.html` from a complete clone. The script checks the recorded digest of each download and the released tree, reads agent messages, and combines them with the corresponding commits by time. It checks each guided step against a unique timestamp or revision. The reading lists in `factory/stories.json` were written after delivery. For another project, provide its own manifest and an empty JSON array as `--stories`, and set `--project` to the new GitHub owner and repository. The index contains excerpts, so review it as carefully as the source logs.

From a full clone, run `python factory/trail.py` or `python factory/trail.py --json`. It checks download and mandate digests, walks the release ancestry and checks for later changes to each frozen tree. Two separate signals let a reviewer trace a commit.

- **Text citation.** Which seat messages included its full SHA? In room 3, the team wrote 12 of the 16 full hashes in conversation.
- **Author receipt.** Did the author's own Band tool result contain both the full SHA and the bracketed seven-character ID followed by the Git subject? All 16 room 3 commits had such a result. Select a diamond in the index or read `author_commit_result_index` in the JSON output for its position. For example, the receipt for `51095b8` is at `room-3.json` → `messages[449]`.

The receipts trace work to a seat. To judge the quality of a review, follow the discussion and the diff. These checks establish consistency with the recorded manifest. The event harness and the judges make the eligibility and scoring decisions.
