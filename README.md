![Bellfoundry. Three agents build and test a daily patch planner.](media/cover.png)

# Bellfoundry

**Dark Factory Hackathon · Exposure track · Team Bellfoundry**

Which upgrade should get the last maintenance window today? Closing one advisory can open another, and a deployment that misses a weekly window may wait seven more days. Bellfoundry is a three-agent Band factory. Its product is an HTTP service that tracks the software a fleet runs and makes that daily decision.

[Read the presentation](media/Bellfoundry.pdf) · [Reproduce the factory](FACTORY.md) · [Inspect the measurements](factory/replay.md)

**Try it without Docker.** [Download the interactive exhibit](https://github.com/KFZ-DaDa/Bellfoundry/raw/refs/heads/main/media/room-index.html). Open the HTML file locally and select **Replay day 8**. Keep the left dial at 8 and move the right one to 10, then 12. Every position uses a saved response from the fourth service. [Recheck all 91 date pairs](factory/daybook.py) against a new instance with `python -B factory/daybook.py`.

**Follow one repair.** Choose **Inside the room** and open **Why did 2,250 turn into 450?** Step through the report, test, repair and retest. Select a commit to find which messages named its full revision. The index includes an offline SHA-256 check for each original room file.

## Run the product

For a live test, start with the fourth build. The following commands need Git, a local Linux Docker Engine and Python 3.12 or later. They run from a full clone and make a fresh, disposable fleet. No account or event kit is needed.

```sh
git clone https://github.com/KFZ-DaDa/Bellfoundry.git
cd Bellfoundry
python -B factory/known.py --browser
```

Open the loopback URL printed by the client, paste `bell-demo`, then choose **Open fleet**. The latest view shows zero risk. Use the day control to set **day 8**. Set **Known by day** to **8** and press Enter. Reopen the day control and repeat with **10**, then **12**. Expect **2,250**, **22,500** and **0**. The program already checked the responses over HTTP before and after a restore. Press Enter in the terminal to close the demo.

To run your own data locally, follow [the service instructions](stage-4/RUN.md). The service comes up empty. Its reset and import interfaces are for isolated tests.

### Use one slot on three machines

To follow the browser walkthrough, start in a full clone on Linux with Git, Python 3.12 or newer and a local Docker Engine. Run `python -B factory/show.py --browser`. It starts a fresh instance of release 2 on an internal Docker network, loads **seven fictional machines** and prints a loopback URL and a demo value. Open that URL on the same machine.

1. Enter `bell-demo`, choose **Open fleet** and filter by **Heron**. You should see four rows. The number at the top is still the whole fleet’s risk, **9,110**.
2. Press Enter in the terminal. The service gets one slot. Its plan upgrades central, forge and quay together, since all three can move to the same release of the same Heron package. The client reports the installed versions through the scanner API.
3. Select **Refresh**. Only reserve remains in the filtered view. It is frozen for days eight and nine. Risk is **1,910** across all four ecosystems. Press Enter in the terminal to remove the disposable instance.

Without `--browser`, the same client runs the assertions and exits. The browser preview forwards reads to the disposable service. Its demo value is local to that example.

### When the same day has three correct readings

Run `python -B factory/known.py` on a clean local Docker host. It starts release 4 and asks about day 8 three times. Change only the date by which the reports had arrived.

| Reports available by | What the reviewer knew | Day 8 risk |
|---|---|---:|
| Day 8 | The last scan still showed the affected version. The fix was due on day 7. | 2,250 |
| Day 10 | Exploitation had started on day 4, a tenfold multiplier. | 22,500 |
| Day 12 | A late scan showed the fix was already in place on day 7. | 0 |

The client checks both the summary and the underlying exposures at five cutoffs before and after an export and restore. For the exact query, see [the replay script](factory/known.py).

### Why one more slot changes everything

Run `python -B factory/ring.py --browser` to give the third release a loop of thirty packages. Each new version needs its neighbor to move too. With 29 slots the only valid plan is empty. With 30 slots all thirty move. The risk stays at **450** until a scan confirms the change. After a restore, open the fleet with `bell-demo`. Compare the latest reading of **0** to the single open item on day zero. Run without `--browser` to check both days from the terminal.

### Two decisions to replay

From a full clone on Linux with Python 3.12 or newer, Git and a local Docker Engine, run `python -B factory/experience.py`. It builds the frozen first release, runs both examples over HTTP on an internal Docker network and discards the instance. No event kit or account is needed.

1. **A penalty survives a restore.** One deployment reports the same affected version twice. Day eight should cost 2,250 points. Export and restore keep that risk total, the original day-seven deadline and the overdue flag.
2. **A smaller fix goes first.** There is one daily slot. A 90-point exposure can be fixed any day. A 60-point exposure can be fixed only once a week. The planner picked the 60-point fix first and the 90-point fix the next day. Seven-day loss was **90**. Spending today's slot on the larger fix would have left seven days of the smaller one, costing **420**.

Use a local, disposable instance. The challenge's reset, export and import interfaces expose or replace simulated state. Keep them off the public internet.

In room 1 on December 17 at 16:11:51 UTC, **Gauge** reduced the first failure to one deployment. Search [the full room](room-1.json) for `2250`. Follow the [HTTP test](stage-1/test_contract.py), [Smith's repair](https://github.com/KFZ-DaDa/Bellfoundry/commit/34bd5149dcdbb1dabcfbd70c473f643b8ea069b0) and **Foreman**'s [integration](stage-1/replay.py). The [factory guide](FACTORY.md) explains the cause, the workload that challenged a speedup and the measurements after review.

## Frozen releases

| Stage | Frozen revision | Full room | Checks | Quarters audited | Simulated days | HTTP requests | Peak (ms) |
|---|---|---|---:|---:|---:|---:|---:|
| [1](stage-1/RUN.md) | [`011e9fe6`](https://github.com/KFZ-DaDa/Bellfoundry/commit/011e9fe6457a600d8c64cd9d89865111531f1768) | [Room 1](room-1.json) | 8/8 | 4/4 | 450 | 25,332 | 101.21 |
| [2](stage-2/RUN.md) | [`adb63246`](https://github.com/KFZ-DaDa/Bellfoundry/commit/adb63246fc6e9f1c5f93f159185cadfbbb6109e8) | [Room 2](room-2.json) | 20/20 | 4/4 | 450 | 31,396 | 194.42 |
| [3](stage-3/RUN.md) | [`e4adb206`](https://github.com/KFZ-DaDa/Bellfoundry/commit/e4adb206b00e4a1a45f8bff253a9f4d394ca20c2) | [Room 3](room-3.json) | 26/26 | 6/6 | 810 | 100,235 | 418.91 |
| [4](stage-4/RUN.md) | [`b8ce386f`](https://github.com/KFZ-DaDa/Bellfoundry/commit/b8ce386f19df937fcb95b0a53f4d0da9f45fedfe) | [Room 4](room-4.json) | 32/32 | 8/8 | 1,080 | 171,144 | 109.82 |

Checks count passes out of tests collected through that stage in the isolated harness on the frozen commit. Gauge queued stages 1–3. After the stage 4 handoff stalled, the operator checked its unmodified commit in a clean clone. Each release repeats earlier checks. The remaining columns come from separate post-delivery replays. Days, requests and peak response time cover audited runs only.

**Review boundary.** Gauge signed off on the first three releases. A disconnect interrupted the fourth handoff. The last two commits remain in Git, outside the Band capture. [See the timing, evidence and separate operator check](FACTORY.md#where-the-fourth-handoff-stopped).

Every release is self-contained. Each room file is the corresponding full Band console download. Check out the default branch with its complete history to use the evidence tools.

[See all seeds, losses, profiles and exact commands](factory/replay.md). Raw loss depends on the workload. There is no held-quarter score in these results.

## Check the evidence

From the root of this clone, `python factory/trail.py` checks the release manifests, compares the tree at each delivery with the one at HEAD, and cross-references author names with full hashes mentioned in Band. It runs offline. [The evidence ledger](factory/evidence.json) holds the measured times, per-seat usage, isolated checks and separate sample-quarter results.

For independent checks, follow the [pinned event setup](https://github.com/band-ai/starfield-buildathon-2026/blob/eaa253c6a54a2c5bb65bc094519f5508f76f1979/docs/participant-guide.md). Run the following in a shell where the event Python environment and Docker are available. Here `result` names this clone and `kit` names the event repository.

```sh
cd kit
python -m harness check ../result --track exposure
python -m harness run --track exposure --repo ../result --all --mode isolated --out ../isolated-report
```

For a separate sample replay on Linux, use the local Docker Engine in the same Linux environment as Python. From the kit directory, the following builds the recorded first release into an ephemeral container on an internal Docker network and plays three generated quarters through HTTP. It runs the organizer's audit after each quarter.

```sh
python -B ../result/factory/measure_quarter.py 1 --kit . --out ../replay --seeds 31337 42971 71663
```

These measurements use the public simulator. The organizers use their own unseen quarters, reference values and additional checks.

## Authorship

The entrant selected the competition and authorized Codex to operate this workflow. Outside the rooms, Codex handled setup, dispatch, post-delivery measurements, documentation and media. The three named Band seats used Codex with **gpt-6.3-astra** at **persistent** effort. They wrote the stage directories, including their tests, and coordinated through Band. The tools in `factory/` handle setup, verification and demonstrations. They stay outside the four service images. The video combines recordings of the actual interfaces, original procedural graphics and music, and locally synthesized Kokoro narration.
