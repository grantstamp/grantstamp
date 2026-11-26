# Grantstamp benchmark results

Run 2026-11-26 11:59 UTC, grantstamp 0.1.0, Python 3.13.18.

## Detection against the registered release build

| Variant | Input | Band | Decision (policy: standard, use: port) |
| --- | --- | --- | --- |
| gcc -O2 (registered) | single executable | exact | deny |
| gcc -O0 -g | single executable | high | deny |
| gcc -O3 | single executable | high | deny |
| gcc -Os | single executable | high | deny |
| clang -O0 | single executable | high | deny |
| clang -O2 | single executable | high | deny |
| clang -O3 -flto | single executable | high | deny |
| gcc -O2, stripped | single executable | high | deny |
| gcc -O2, 50 random bytes flipped | single executable | high | deny |
| recompiled with half the strings rewritten | single executable | high | deny |
| ported folder: recompiled binary, copied and edited assets, re-encoded image | folder (9 files) | exact | deny |
| synthetic decompiler output (40% of the strings, renamed functions) | C source file | high | deny |

## Cross-matches between unrelated system executables

60 executables registered under 60 separate owners; 400 other executables checked by a registered agent (who also sees low bands). Matches are split by Debian source package: programs built from the same source share real code, so only matches across different source packages count as false-positive candidates.

| Band | All checks | Same source package | Different source packages |
| --- | --- | --- | --- |
| none | 372 (93.0%) | - | - |
| low | 7 (1.8%) | 5 | 2 |
| medium | 19 (4.8%) | 19 | 0 |
| high | 2 (0.5%) | 2 | 0 |
| exact | 0 (0.0%) | 0 | 0 |

Examples of medium-or-higher cross-matches:

- dds.so (imagemagick) matched meta.so (imagemagick): medium
- icon.so (imagemagick) matched cip.so (imagemagick): medium
- viff.so (imagemagick) matched meta.so (imagemagick): medium
- mtv.so (imagemagick) matched meta.so (imagemagick): medium
- json.so (imagemagick) matched meta.so (imagemagick): high
- updvitype (texlive-bin) matched odvitype (texlive-bin): high
- getoff-x86-linux (valgrind) matched getoff-amd64-linux (valgrind): medium
- mat.so (imagemagick) matched meta.so (imagemagick): medium
- hrz.so (imagemagick) matched meta.so (imagemagick): medium
- aai.so (imagemagick) matched meta.so (imagemagick): medium

Mean check round-trip (fingerprint + registry, local): 32 ms per file.

## Local fingerprinting throughput

256 MiB random file, all layers: 21 MiB/s on this machine (single core, numpy CDC).
