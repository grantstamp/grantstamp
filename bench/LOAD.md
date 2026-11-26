# Grantstamp load benchmark (PostgreSQL 16)

Run 2026-11-26, grantstamp 0.2.1, PostgreSQL 16, 2 vCPU, x86_64, Python 3.13.18. The registry, the database and the
caller all ran on this one machine and shared its processors, with real HTTP over loopback and signed
requests. The registry ran as one uvicorn worker in its own process. Numbers from another machine or over
the internet will differ; rerun with `python bench/load_bench.py`.

## What was registered

3,000 ELF executables and shared libraries from this system (1,154 MiB), as
120 stamps of 25 files under 40 owners.

| Measure | Value |
| --- | --- |
| Fingerprinting for registration | 17.7 MiB/s on one core |
| Registration, end to end | 46.4 files/s; 431.8 ms per 25-file stamp (median) |
| Features stored | 2,524,530 (842 per file) |
| Database growth | 222.0 MiB: 75.8 KiB per file, 92.2 bytes per feature, indexes included |

## Check latency, one caller at a time

Round trip for one file, in milliseconds: sign the request, HTTP over loopback, match, apply the policy,
sign the receipt. Fingerprinting the file first is separate: 16.4 ms for
a mean file of 347 KiB, and the request it sends is 12.4 KiB.

| Request | p50 | p95 | p99 | max | n |
| --- | --- | --- | --- | --- | --- |
| Check a registered file | 15.1 | 87.0 | 220.7 | 303.3 | 300 |
| Check an unrelated file | 12.3 | 62.5 | 81.1 | 149.6 | 300 |
| Exact lookup by hash prefix | 1.5 | 2.0 | 2.5 | 6.9 | 200 |
| Search stamps by title | 2.3 | 3.1 | 4.0 | 21.4 | 120 |
| Browse the newest stamps | 2.9 | 3.8 | 4.4 | 5.3 | 100 |

Bands returned for registered files: {'exact': 294, 'high': 4, 'low': 2}. For unrelated files from the same distribution
(which share real library code): {'none': 215, 'low': 33, 'medium': 25, 'high': 25, 'exact': 2}.

A registered file can come back below exact when the same file is also registered by another owner: files
that several owners hold count as weak evidence for any one of them.

## Throughput with several callers

| Callers at once | Checks per second |
| --- | --- |
| 1 | 57.9 |
| 4 | 53.3 |
| 16 | 44.2 |

The prototype keeps one database connection, so checks run one after another however many callers there
are. A connection pool and more than one worker are the first things to add when traffic needs it.

## Audit

Downloading and verifying the whole log (221 entries) took 0.02 s.
