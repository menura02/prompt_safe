# Detection eval (94 rows)

## Per category

| type | TP | FP | FN | precision | recall | F1 |
|---|---|---|---|---|---|---|
| API_KEY | 17 | 2 | 0 | 0.895 | 1.000 | 0.944 |
| CREDIT_CARD | 17 | 1 | 0 | 0.944 | 1.000 | 0.971 |
| IBAN | 12 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| JWT | 5 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PRIVATE_KEY | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| TCKN | 18 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| **OVERALL (micro)** | 75 | 3 | 0 | 0.962 | 1.000 | 0.980 |

## Per tag

| tag | rows | TP | FN | FP | recall | false-positive row rate |
|---|---|---|---|---|---|---|
| evasion | 23 | 28 | 0 | 0 | 1.000 | 0.000 |
| negative | 36 | 0 | 0 | 2 | 1.000 | 0.056 |
| positive | 35 | 47 | 0 | 1 | 1.000 | 0.029 |

## Missed (FN)

none

## Wrong matches (FP)

h046(API_KEY), h060(CREDIT_CARD), h092(API_KEY)
