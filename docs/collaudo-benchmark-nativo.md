# Native CPU benchmark V2: installed three-node scenario

Source revision: `6badd90694c6820993fe849699fcffa0184f8f15`. Independent artifact and native database verification: **PASS**.

The measured distributed run is faster than Ubuntu serial execution in this scenario, while Ubuntu local parallel execution has the lowest median. No software registrations or worker-policy changes were needed. This report excludes the subsequent Windows native QA campaign.

## Scenario and interpretation

S = one Ubuntu Core job executing the three parts serially. L = one Ubuntu Core job owning three concurrent Python child processes. D = three Core jobs, one part each on Ubuntu, Windows and Kali. Each case counts primes in [2, 1,000,000), [1,000,000, 2,000,000), [2,000,000, 3,000,000), two passes per part. The independent sieve oracle is **78,498 / 70,435 / 67,883**, totaling **216,816** distinct interval counts per case. All nine cases match exactly.

Three repetitions used rotated order: S–L–D; D–S–L; L–D–S. Three synthetic JSON files of 262,144 bytes each were generated locally on each node before the measured cases. They have identical SHA-256 values. The measured phase transferred **0 dataset bytes / 0 dataset seconds**. This is a prepositioned-input scenario; it is not a cold-data or transfer-speed benchmark.

| Mode | Median execution total (s) |
| --- | ---: |
| S · Ubuntu serial | 20.126834 |
| L · Ubuntu local parallel | 10.156654 |
| D · distributed triad | 11.141796 |

| Ratio of median durations | Value |
| --- | ---: |
| S / L | 1.981640 |
| S / D | 1.806426 |
| L / D | 0.911581 |

D takes 9.70% longer than L here. The S / D ratio is a scenario-specific comparison against serial execution; it does not show an advantage over the local parallel baseline.

## All measured cases

All values below are seconds. `Compute critical` is the maximum per-worker (or local-child) compute duration, not summed CPU time. `CPU sum` includes the local parallel parent plus its children.

| Case | Repetition | Mode | Execution total | Compute critical | Worker critical wall | CPU sum | Coordination residual |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | S | 20.923298 | 20.215418 | 20.218827 | 20.211611 | 0.704471 |
| 1 | 1 | L | 9.962734 | 9.425479 | 9.523702 | 21.193041 | 0.439032 |
| 2 | 1 | D | 11.967696 | 9.107635 | 9.109431 | 18.030030 | 2.858265 |
| 3 | 2 | D | 11.141796 | 9.136268 | 9.138225 | 17.753098 | 2.003571 |
| 4 | 2 | S | 19.819231 | 19.178676 | 19.182180 | 19.137292 | 0.637052 |
| 5 | 2 | L | 10.194576 | 9.551133 | 9.652619 | 22.779840 | 0.541957 |
| 6 | 3 | L | 10.156654 | 9.420674 | 9.526901 | 23.511520 | 0.629753 |
| 7 | 3 | D | 11.095353 | 9.100078 | 9.101859 | 17.832241 | 1.993494 |
| 8 | 3 | S | 20.126834 | 19.601633 | 19.605190 | 19.604272 | 0.521644 |

| Case | Worker read sum | Submit RPC | Poll RPC | Poll sleep | Job creation → program marker, per node |
| ---: | ---: | ---: | ---: | ---: | --- |
| 0 | 0.002833 | 0.016354 | 0.863260 | 20.039291 | ubuntu 0.240645 |
| 1 | 0.003270 | 0.013587 | 0.428121 | 9.517606 | ubuntu 0.219011 |
| 2 | 0.058983 | 2.362524 | 7.342254 | 2.254142 | ubuntu 0.282919; windows 0.602665; kali 0.454083 |
| 3 | 0.003380 | 1.118659 | 8.010277 | 2.003607 | ubuntu 0.300280; windows 0.528342; kali 0.503521 |
| 4 | 0.002946 | 0.016906 | 0.760248 | 19.036882 | ubuntu 0.184482 |
| 5 | 0.003529 | 0.017805 | 0.403972 | 9.767452 | ubuntu 0.229973 |
| 6 | 0.003499 | 0.016919 | 0.364854 | 9.768914 | ubuntu 0.225856 |
| 7 | 0.003156 | 1.181569 | 7.650030 | 2.254094 | ubuntu 0.288932; windows 0.613079; kali 0.453776 |
| 8 | 0.003006 | 0.015603 | 0.822067 | 19.284953 | ubuntu 0.292755 |

Job creation → marker combines queueing, launch, interpreter startup and scheduling; it is not pure queue latency. Coordination residual = execution total − maximum worker wall duration. It also includes staggered starts, waits and polling boundaries; it is not pure network cost. Poll/RPC time overlaps useful worker execution, so these columns must not be added to worker durations. The JSON companion preserves full precision and per-job marker envelopes.

## Shared machines and background load

The machines remained in normal use. Eleven saved resource observations per node (initial, nine case preflights, final) were fresh and showed no held Vincula resource claims. CPU percentages below are brief point-in-time observations, not case-average utilization or an attribution to particular applications.

| Node | Observed CPU range (%) | Available RAM min–max (GiB) | Logical CPU capacity |
| --- | ---: | ---: | ---: |
| kali | 0.00–28.57 | 5.657–5.727 | 4 |
| ubuntu | 7.50–33.33 | 11.006–11.137 | 8 |
| windows | 3.45–61.29 | 3.161–3.625 | 8 |

CPU and RAM requests are admission declarations, not enforced OS caps. S and each D job requested 1,000 CPU millis / 64 MiB; L requested 3,000 CPU millis / 192 MiB. Each node retained max_jobs = 1 and full/native opt-in. L owns three child processes within one supervised job; it does not bypass the one-job admission setting. No GPU work was measured.

## Integrity, lifecycle and limits

All **18 original UUIDs** (3 setup + 15 measured) were submitted exactly once, reached completed/exit 0, had untruncated stdout and empty program stderr, and matched the original manifest/argv. All nine case JSON documents match the aggregate result and their original terminal stdout. The independent Python audit recomputed every metric, median and ratio with integer-safe timestamp parsing.

After the campaign, one read-only native SQLite snapshot per node confirmed **10 Ubuntu / 4 Windows / 4 Kali** original jobs, exactly one current-generation worker launch and one released resource claim per job, unchanged manifests, and zero active claims. The 27 installed helpers, complete 270-file source tree, saved MCP profiles, access policies and QA grants remained unchanged. No new Core jobs, service changes, reboots or GUI actions were used by this audit.

The SQL schema has no explicit per-process cleanup-confirmed column for these ordinary process jobs. The audit establishes terminal outcomes and resource-claim release; it does not claim an independent kernel process-tree enumeration. Windows transport stderr contains only the already known OpenSSH post-quantum key-exchange advisory. The first local audit driver stopped after saving the successful Windows receipt; only the previously unstarted Kali read was then completed. Ubuntu and Windows reads were not repeated.

Preparations and timing are separate from measured-case execution:

- Independent reference preparation: **0.034551 s**.
- Three-node synthetic fixture preparation: **4.063442 s**.
- MCP session opening: **1.144128 s**.
- Total campaign: **150.746611 s**.

Fixtures were retained for diagnosis (cleanup was not requested by this benchmark). Three repetitions on heterogeneous shared machines, with no cache flushing, affinity, thermal or frequency control, support this specific comparison only. They do not establish universal speedup or isolated scheduler/network performance.

The companion JSON lists all original UUIDs, exact timing values, oracle/input hashes, resource observations and SHA-256 provenance of the original evidence. It contains no credentials, user paths or account security identifiers.

- Scenario specification SHA-256: `d502beeb05d5040060674adf984ce7b4485b2237e16b9b90f1103040052508cf`
- Controller SHA-256: `c4a97259de3668b2f860eefbc1bee6cfae0bfdd0d9eae4cf02c9c0c3264cd407`
- Benchmark program SHA-256: `014621b47f9d81a936190211fa722b5e38a601cc4a6c3f33c22aaca9c74a0033`
- Companion JSON SHA-256: `2d08c91b9593b3450cc6cffd90b344579cbe1dd15c24edeea14982d9b110b925`

[Structured receipt](collaudi/2026-11-29-native-cpu-benchmark.json) · [Reproduction protocol](benchmark-native-tre-nodi.md).
