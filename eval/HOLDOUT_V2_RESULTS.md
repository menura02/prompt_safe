<!-- Baseline: v0.13.1 (develop 5fc714d), measured 2026-12-02. -->
> **Blind holdout v2.** 107 synthetic rows written by a QA engineer who did not read `backend/analyzer.py`, `eval/` or `backend/tests/`.
> The set is frozen: the analyzer is never tuned against it, and its misses are documented, not fixed by looking at the rows.
> This file records the **v0.13.1 baseline**; later results are compared against it in the README.

# Detection eval (107 rows)

## Per category

| type | TP | FP | FN | precision | recall | F1 |
|---|---|---|---|---|---|---|
| API_KEY | 18 | 2 | 0 | 0.900 | 1.000 | 0.947 |
| CREDIT_CARD | 21 | 1 | 0 | 0.955 | 1.000 | 0.977 |
| IBAN | 9 | 0 | 1 | 1.000 | 0.900 | 0.947 |
| JWT | 5 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PRIVATE_KEY | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| TCKN | 13 | 0 | 1 | 1.000 | 0.929 | 0.963 |
| **OVERALL (micro)** | 70 | 3 | 2 | 0.959 | 0.972 | 0.966 |

## Per tag

| tag | rows | TP | FN | FP | recall | false-positive row rate |
|---|---|---|---|---|---|---|
| evasion | 26 | 28 | 2 | 1 | 0.933 | 0.038 |
| negative | 44 | 0 | 0 | 2 | 1.000 | 0.045 |
| positive | 37 | 42 | 0 | 0 | 1.000 | 0.000 |

## Missed (FN)

v2-080(TCKN), v2-094(IBAN)

## Wrong matches (FP)

v2-044(API_KEY), v2-077(API_KEY), v2-094(CREDIT_CARD)
