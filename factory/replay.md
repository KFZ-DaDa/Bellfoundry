# Run ledger

Each row is a fresh quarter generated with the pinned public simulator. For every completed run the operator sent the simulated events through HTTP, played each day’s plan, and ran the simulator’s state audit. “Peak” is the longest request measured by the simulator. Loss is cumulative, so values are comparable only for the same workload. The organizers play unseen quarters.

| Stage | Seed | Profile | Scale | Days | Audit | Loss | Calls | Peak (ms) |
|---|---:|---|---|---:|---|---:|---:|---:|
| 1 | 31337 | — | default | 90 | pass | 46,292,527 | 5,155 | 44.23 |
| 1 | 42971 | — | default | 90 | pass | 30,744,448 | 5,010 | 101.21 |
| 1 | 71663 | — | default | 90 | pass | 29,085,582 | 4,925 | 35.98 |
| 1 | 7127 | — | largest | 180 | pass | 87,975,325 | 10,242 | 83.64 |
| 2 | 31337 | — | default | 90 | pass | 24,564,615 | 6,396 | 91.31 |
| 2 | 42971 | — | default | 90 | pass | 12,268,254 | 6,179 | 47.23 |
| 2 | 71663 | — | default | 90 | pass | 18,281,164 | 6,057 | 115.96 |
| 2 | 7127 | — | largest | 180 | pass | 57,867,757 | 12,764 | 194.42 |
| 3 | 31337 | standard | default | 90 | pass | 74,841,246 | 9,702 | 222.85 |
| 3 | 42971 | shared | default | 90 | pass | 70,666,469 | 9,736 | 281.96 |
| 3 | 71663 | staggered | default | 90 | pass | 64,786,250 | 9,678 | 286.79 |
| 3 | 7127 | standard | largest | 180 | pass | 370,840,871 | 23,178 | 418.91 |
| 3 | 7127 | shared | largest | 180 | pass | 569,736,830 | 24,067 | 32.71 |
| 3 | 7127 | staggered | largest | 180 | pass | 504,168,901 | 23,874 | 113.98 |
| 4 | 31337 | standard | default | 90 | pass | 92,595,501 | 11,325 | 26.33 |
| 4 | 42971 | shared | default | 90 | pass | 87,580,043 | 11,506 | 48.49 |
| 4 | 71663 | staggered | default | 90 | pass | 88,642,958 | 11,276 | 49.95 |
| 4 | 83189 | interrupted | default | 90 | pass | 116,895,593 | 11,477 | 52.26 |
| 4 | 7127 | standard | largest | 180 | pass | 429,569,638 | 30,614 | 85.70 |
| 4 | 7127 | shared | largest | 180 | pass | 636,798,255 | 31,661 | 109.82 |
| 4 | 7127 | staggered | largest | 180 | pass | 606,184,261 | 31,711 | 69.54 |
| 4 | 7127 | interrupted | largest | 180 | pass | 719,413,953 | 31,574 | 50.28 |

## Run these samples

Use the environment in the [README](../README.md). Start in the pinned kit directory, with the result repository beside it. The script creates and removes one disposable container per command. Seeds follow the public simulator’s profile order, starting at the first profile unless a command specifies a different one. Keep that seed order to reproduce the workloads. Timings depend on the host.

```sh
python -B ../result/factory/measure_quarter.py 1 --kit . --out ../replay --seeds 31337 42971 71663
python -B ../result/factory/measure_quarter.py 1 --kit . --out ../replay --max-size --seeds 7127
python -B ../result/factory/measure_quarter.py 2 --kit . --out ../replay --seeds 31337 42971 71663
python -B ../result/factory/measure_quarter.py 2 --kit . --out ../replay --max-size --seeds 7127
python -B ../result/factory/measure_quarter.py 3 --kit . --out ../replay --seeds 31337 42971 71663
python -B ../result/factory/measure_quarter.py 3 --kit . --out ../replay --max-size --seeds 7127
python -B ../result/factory/measure_quarter.py 3 --kit . --out ../replay --max-size --start-profile shared --seeds 7127 7127
python -B ../result/factory/measure_quarter.py 4 --kit . --out ../replay --seeds 31337 42971 71663 83189
python -B ../result/factory/measure_quarter.py 4 --kit . --out ../replay --max-size --seeds 7127
python -B ../result/factory/measure_quarter.py 4 --kit . --out ../replay --max-size --start-profile shared --seeds 7127 7127 7127
```

The JSON report in `../replay/measurements` includes each day’s loss increment and request count. The simulator runs additional state comparisons after the last step. See [evidence.json](evidence.json) for the sample dimensions, elapsed seconds, final outcomes and the isolated checks. The fourth build has a post-run operator check and no final seat verdict.

## Reproduce the policy comparisons

The comparisons in [FACTORY.md](../FACTORY.md) use each release’s own workload generator, separate from the runs above. With Python 3.12, from the result repository root, run the following commands. They use no external service.

```sh
(cd stage-1 && python -B comparison.py --start 1049 --seeds 8)
(cd stage-2 && python -B comparison.py --start 1049 --seeds 8)
(cd stage-3 && python -B comparison.py --start 1049 --seeds 4)
(cd stage-4 && python -B comparison.py --start 1049 --seeds 4)
```
