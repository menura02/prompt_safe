# Detection eval: current analyzer (154 rows)

## Per category

| type | TP | FP | FN | precision | recall | F1 |
|---|---|---|---|---|---|---|
| API_KEY | 21 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| CREDIT_CARD | 35 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| IBAN | 7 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| JWT | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PRIVATE_KEY | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| TCKN | 27 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| **OVERALL (micro)** | 99 | 0 | 0 | 1.000 | 1.000 | 1.000 |

## Per tag

| tag | rows | TP | FN | FP | recall | false-positive row rate |
|---|---|---|---|---|---|---|
| evasion | 35 | 36 | 0 | 0 | 1.000 | 0.000 |
| negative | 60 | 0 | 0 | 0 | 1.000 | 0.000 |
| positive | 59 | 63 | 0 | 0 | 1.000 | 0.000 |

## Missed (FN)

none

## Wrong matches (FP)

none
