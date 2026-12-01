# Reliability work — 2026-12-01

The active model remains `v20261001_104517`; model-only blocking remains
disabled. Its false positives on ordinary sites remain unresolved.

## Historical research diagnostic

We replayed a previously prepared 2022–2023 DeepURLBench test sample against
the active model and `v20261125_071843`, excluding invalid URLs and domains
appearing in each model's recorded inputs. The [source dataset](https://huggingface.co/datasets/DeepInstinct/DeepURLBench)
is CC BY-NC 4.0 and this replay is for noncommercial research only. It has
both labels across HTTP and HTTPS.

| Model | Rows scored | Benign false-positive rate | Phishing recall |
| --- | ---: | ---: | ---: |
| Active `v20261001_104517` | 28,039 | 95.41% | 99.54% |
| Candidate `v20261125_071843` | 27,682 | 77.28% | 95.91% |
| Scheme-invariant `v20261201_145200` | 27,682 | 77.98% | 96.69% |

The datasets have different counts after model-specific input-domain exclusion.
This is a reused historical diagnostic, not a fresh acceptance set or a
measurement of current traffic. All three models were created after the benchmark
period, so this replay does not temporally qualify them. No listed URLs were
visited. The aggregate report is
`data/realworld/evaluations/deepurlbench_diagnostic_20261201.json`.
The scheme-invariant replay is in
`data/realworld/evaluations/deepurlbench_diagnostic_scheme_invariant_20261201.json`.

## Scheme-invariant challenger

Candidate `v20261201_145200` uses an opt-in model representation that masks
the input URL's scheme in both training and inference while retaining the
original labels, host, path, query and explicit port. This prevents the model
from using the input scheme alone, but HTTP and HTTPS can serve different
content and the change does not establish that either URL is safe.

On reused development datasets, it had 1/107 benign false positives and
6/106 phishing misses in frozen regression, and 3/21 homepage false positives.
It detected 51/51 entries in the October 5 OpenPhish archive and 282/291 in
the December 1 feed after excluding all recorded input domains. Those feeds
contain positives only; the December 1 snapshot also predates model creation.
The candidate fails the frozen recall and homepage gates, includes undated
inputs, and remains unpromoted. It does not resolve active-model accuracy.

## Operational corrections

- Feed freshness is checked per URL row. A newer row no longer makes older or
  untimed entries actionable; entries expire independently even when the file
  does not change.
- The official-homepage policy preserves the raw model score separately and
  returns a null adjusted risk score instead of asserting zero risk. The UI
  displays this as unavailable.
- A PhishTank result is confirmed only when it is in the database, verified,
  and valid. A single VirusTotal vendor detection is kept as evidence rather
  than automatically becoming a confirmed phishing verdict.
- OpenPhish refreshed on December 1 with 300 entries. URLhaus remains skipped
  because its authentication key is not configured.
