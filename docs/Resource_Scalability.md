# Resource and scalability evidence — issue #76

This run supplies scoped evidence for NTC-05 (NFR-06) and NTC-06 (NFR-07).
Neither test is a full requirement pass: live office capture/analysis and visible
browser refresh still need measurement. Do not mark the issue's acceptance
criteria complete based solely on these numbers.

## Reproduce

From the repository root, with Python 3.11 or later:

```sh
python -m venv .venv
.venv/bin/pip install -e '.[measure]'
.venv/bin/python scripts/measure_nfr_resources.py --output results/nfr76.json
```

Use a free loopback port (default 8766; override with `--port`). The script needs
network-interface enumeration and localhost sockets, but no root privileges.
Allow about 80 seconds. It uses temporary databases, captures, and credentials;
it terminates its child processes and deletes temporary state on exit. The JSON
contains no passwords or API keys. An assertion or HTTP failure aborts the run;
output is written only after successful completion of all measurements.

## Method

NTC-05: a separate Python process loads production recorder/reporting modules,
then waits idle. psutil samples RSS and process CPU every second for five seconds.
It next replays `tests/fixtures/http_dns.pcap` repeatedly through the production
`SessionRecorder.write_frame` for 30 seconds, sleeping 1 ms per frame (a ceiling
of 1000 frames/s, rather than an assertion about actual office traffic).
Every frame is flushed to PCAPNG. The JSON includes frame count, output size,
fixture SHA-256 and individual samples. RSS is resident memory, not virtual memory;
MB means 1,000,000 bytes. CPU is psutil process CPU, where 100% represents one
logical core. The first CPU baseline is discarded before idle sampling.

This workload measures file reading and recording; it excludes live adapter
acquisition, Zeek analysis, external child processes and OS packet buffers. The
idle process is the benchmark worker with PPS modules loaded, not a claim that
all possible deployed agent configurations share this footprint.

NTC-06: one real Uvicorn central service and ten independent `pps-agent report`
processes run on the same host. Each agent has its own results database, a
synthetic completed session, and a separately registered API key. Each reports
once per second. The controller logs in as an isolated bootstrap admin and
samples the five endpoints used by dashboard refresh (health, interfaces,
agents, alerts, sessions) seven times, sleeping five seconds between rounds.
The five requests are sequential, unlike the browser's parallel requests.
Every round requires exactly ten online agents, ten visible sessions, successful
HTTP responses and ten live reporter processes. Raw per-endpoint latencies and
round start times are retained. No load balancer or WAN is involved.

**API round duration and polling start-to-start intervals are not measurements
of browser rendering or the dashboard timer.** The dashboard source configures
5000 ms, but that alone does not validate a <=10 s visible refresh interval.
No Browser runtime was connected during this session (browser discovery returned
an empty list), so that part remains unmeasured.

## Recorded run

See [raw samples and environment](measurements/issue76.json). The JSON identifies
the source baseline, UTC run time, OS, Python, CPU count, physical memory and
measurement dependency versions. Summary numbers are recorded below. This is a single short run, not a long-duration or multi-host capacity claim.

## Remaining validation

- NTC-05: on the target deployment host, run a real capture or successful
  Zeek-backed import, sample idle RSS and sustained CPU with psutil/Task Manager,
  and record traffic volume, interval and any analysis child-process CPU/RAM.
  Compare idle RSS with 500 MB and sustained CPU with one core.
- NTC-06: with ten reporting processes active, sign in to the dashboard in a
  supported browser. Record at least six consecutive completed visible refresh
  times (e.g. changes to the Last updated indicator), their intervals and agent
  counts, with any console/network errors. Verify every interval <=10 seconds.
  Repeat across machines if a distributed deployment claim is needed.

Status (19 Nov 2026): this work was merged in PR #80, which closed #76. The
browser-visible refresh with ten agents was measured separately for NTC-06
(`scripts/measure_browser_refresh.py`, refresh every 4.96 to 5.02 s; see the Test
Plan). Live office-load capture for NTC-05 remains unmeasured, so NFR-06 is
recorded as partly met.

## Results — 2026-11-05T13:18:40.418488+00:00

| Measurement | Observed | Interpretation |
|---|---:|---|
| Peak idle RSS (5 samples) | 113.54 MB | Below 500 MB for this worker |
| Replay CPU, mean / peak 1 s sample | 5.48% / 17.00% | 100% = one core; replay only |
| Frames recorded / interval | 26364 / 30.006 s | Nonempty PCAPNG produced |
| Online agents / sessions per API round | 10 / 10, all 7 rounds | Authenticated CLI reporters stayed running |
| Slowest five-endpoint API round | 0.0252 s | Excludes browser rendering |
| API poll start intervals, min / max | 5.0085 / 5.0253 s | Controller sleep plus previous request time |

Validation: benchmark completed successfully; 32 relevant recorder, multi-agent
and dashboard refresh tests passed; Ruff and `git diff --check` passed.

The machine was not isolated from background activity. These results describe
this run and do not establish an upper bound for other hosts or workloads.
