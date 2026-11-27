# Grantstamp load benchmark (PostgreSQL 16)

Run 2026-11-27, grantstamp 0.3.1, PostgreSQL 16, 2 vCPU, x86_64, Python 3.13.18. The registry, the database and the
caller all ran on this one machine and shared its processors, with real HTTP over loopback and signed
requests. The registry ran as one uvicorn worker in its own process. Numbers from another machine or over
the internet will differ; rerun with `python bench/load_bench.py`.

## What was registered

3,000 ELF executables and shared libraries from this system (1,154 MiB), as
120 stamps of 25 files under 40 owners.

| Measure | Value |
| --- | --- |
| Fingerprinting for registration | 23.0 MiB/s on one core |
| Registration, end to end | 61.7 files/s; 304.9 ms per 25-file stamp (median) |
| Features stored | 2,524,530 (842 per file) |
| Database growth | 222.0 MiB: 75.8 KiB per file, 92.2 bytes per feature, indexes included |

## Check latency, one caller at a time

Round trip for one file, in milliseconds: sign the request, HTTP over loopback, match, apply the policy,
sign the receipt. Fingerprinting the file first is separate: 13.5 ms for
a mean file of 347 KiB, and the request it sends is 12.4 KiB.

| Request | p50 | p95 | p99 | max | n |
| --- | --- | --- | --- | --- | --- |
| Check a registered file | 11.6 | 65.6 | 161.1 | 293.3 | 300 |
| Check an unrelated file | 8.0 | 39.7 | 59.8 | 177.7 | 300 |
| Exact lookup by hash prefix | 1.0 | 1.5 | 2.3 | 5.7 | 200 |
| Search stamps by title | 1.7 | 2.2 | 2.5 | 3.3 | 120 |
| Browse the newest stamps | 2.0 | 2.9 | 3.3 | 5.7 | 100 |

Bands returned for registered files: {'exact': 300}. For unrelated files from the same distribution
(which share real library code): {'none': 215, 'low': 33, 'medium': 25, 'high': 24, 'exact': 3}.

The stamps in this run are shared, because system files overlap between the 40 owners; a shared file still
matches as exact. A registered file comes back below exact only when another owner holds the same file
under an exclusive stamp, which the registry has refused since 0.3.

## Throughput with several callers

| Callers at once | Checks per second |
| --- | --- |
| 1 | 65.4 |
| 4 | 66.0 |
| 16 | 60.9 |

The prototype keeps one database connection, so checks run one after another however many callers there
are. A connection pool and more than one worker are the first things to add when traffic needs it.

## Audit

Downloading and verifying the whole log (160 entries) took 0.01 s.
