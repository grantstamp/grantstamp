# Contributing

Thank you for helping. Grantstamp is small on purpose: one protocol, one website and two Python packages. `grantstamp` (in `src/`) is the client, CLI, MCP server and hook, under Apache-2.0. `grantstamp-server` (in `server/`) is the registry, under AGPL-3.0-only.

## Set up

```bash
git clone https://github.com/grantstamp/grantstamp && cd grantstamp
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,images]" -e "./server[postgres]"
pytest                      # unit + integration tests (needs gcc or clang for the toy game)
python examples/demo.py     # end-to-end story
python bench/run_bench.py   # detection and false-positive benchmark
```

Postgres tests run when `GRANTSTAMP_TEST_PG` points at a database: `GRANTSTAMP_TEST_PG=postgresql://user@localhost/grantstamp pytest tests/test_postgres.py`.

## Rules that keep the protocol stable

- Feature-hash domains (`dm/str/v1`, `dm/chunk/v1`, `dm/win/v1`), the CDC table and multiplier, and the string normalisation rules are **protocol constants**. Changing them breaks every existing registration. Propose a new version instead (`v2` domains), with a migration plan.
- Any change to `fingerprint/strings.py` must be mirrored in `site/assets/grantstamp-check.js`. `tests/test_js_parity.py` enforces this.
- The client must never depend on the server package; CI checks this.
- Matching thresholds live in `server/src/grantstamp_server/matching.py`. Run the benchmark before and after a change and include both results in the pull request.

## Pull requests

Keep them focused, add tests, and describe user-visible changes in `CHANGELOG.md`. By contributing you agree that your contribution is licensed under the licence of the directory it lands in: AGPL-3.0-only for `server/`, CC BY 4.0 for specification text in `spec/`, and Apache-2.0 for everything else. Sign off your commits (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).
