# Detection eval (94 rows)

## Per category

| type | TP | FP | FN | precision | recall | F1 |
|---|---|---|---|---|---|---|
| API_KEY | 15 | 2 | 0 | 0.882 | 1.000 | 0.938 |
| CREDIT_CARD | 15 | 1 | 0 | 0.938 | 1.000 | 0.968 |
| IBAN | 7 | 0 | 2 | 1.000 | 0.778 | 0.875 |
| JWT | 5 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PRIVATE_KEY | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| TCKN | 12 | 0 | 1 | 1.000 | 0.923 | 0.960 |
| **OVERALL (micro)** | 60 | 3 | 3 | 0.952 | 0.952 | 0.952 |

## Per tag

| tag | rows | TP | FN | FP | recall | false-positive row rate |
|---|---|---|---|---|---|---|
| evasion | 23 | 20 | 3 | 1 | 0.870 | 0.043 |
| negative | 36 | 0 | 0 | 2 | 1.000 | 0.056 |
| positive | 35 | 40 | 0 | 0 | 1.000 | 0.000 |

## Missed (FN)

h026(TCKN), h048(IBAN), h059(IBAN)

## Wrong matches (FP)

h046(API_KEY), h048(CREDIT_CARD), h092(API_KEY)
