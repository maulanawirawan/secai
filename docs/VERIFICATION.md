# How secai is checked against the real thing

Own test files share the author's mistakes. In December 2026 that happened
here: three Windows tools looked for an XML namespace that Windows does not
use. Their fixtures had the same wrong namespace, so every test was green, and
a real DCSync event ended in "0 findings".

Since then, parsers are also compared with something the author did not write.

## Event logs and Sigma rules

The public [Sigma](https://github.com/SigmaHQ/sigma) collection publishes real
event logs next to many of its rules. Measured on 2026-12-23 with commit
`ddf1d4f` (2026-11-28), on Windows 11 with Python 3.12:

| Question | Result |
|---|---|
| Does each rule hit the log that was recorded for it? | 474 of 474 |
| Is each event identical to the XML that `wevtutil` renders? | 509 of 509 |
| How many of the 3,164 rules in `rules/` become a query? | KQL 100%, EQL 96.2%, SPL 95.9%, Lucene 95.2% |

Repeat it (about half a minute):

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma
python benchmarks/verify_evtx_sigma.py --sigma sigma             # any system
python benchmarks/verify_evtx_sigma.py --sigma sigma --windows   # adds wevtutil
```

What this does not show:

- **False positives.** The logs were recorded to trigger rules. How noisy a
  rule is on a normal machine depends on the rule and on your environment.
- **Query results.** The converted queries were not run in a live workspace.
  "Converted" means that every part of the rule has a counterpart in the target
  language. Field names stay as in the rule and must be mapped to your tables.
- **One log** was skipped in the `wevtutil` comparison, because the system
  refused to start the command with that file name. secai reads the file.
- About 190 Windows rules were not evaluated because secai does not know their
  log source yet. `secai hunt` prints that number on every run.

## Other parts

| Part | Compared with | Result |
|---|---|---|
| Image hash in `driver_hash_audit` | the digest in the embedded signature of 290 drivers of a Windows 11 installation | 290 of 290 identical |
| Decompression in `win_exec_artifacts` | 60 blocks compressed by Windows (`RtlCompressBuffer`) | 60 of 60 identical |
| Registry reader in `win_exec_artifacts` | hives written by Windows (`RegLoadAppKey`), names and values known | identical, including a 40,000-byte value |
| YAML reader `_miniyaml` | a common reference parser on 10,560 rule and template files | 10,558 identical, 1 refused (duplicate key), 1 differs in a line break |
| `sbom_gen` | 28 real lockfiles | all read; two alarms on an npm alias were wrong and led to a fix |

These were one-time measurements. The registry hives and the compressed file
are in `tests/fixtures/win_artifacts` and run with the test suite.

Not compared with real data yet: prefetch files (the layout follows public
documentation, only the compression is verified), ShimCache and AmCache (the
hives are real, the values in them are made by hand), and the identity and
cloud log tools, whose samples follow the vendors' documentation. If you can
share a redacted sample that is read wrongly, please
[open an issue](https://github.com/maulanawirawan/secai/issues).

## Web checks

The 63 checks in `assets/checks` carry one or more answers that must match and
lookalikes that must not. The samples were written from the documented format
of each service, not recorded from live hosts. In use, a match has to repeat
and must not appear on a random path of the same host.
