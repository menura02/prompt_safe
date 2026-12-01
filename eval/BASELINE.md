# Baseline: v0.9.1 analyzer (154 rows)

## Per category

| type | TP | FP | FN | precision | recall | F1 |
|---|---|---|---|---|---|---|
| API_KEY | 8 | 2 | 13 | 0.800 | 0.381 | 0.516 |
| CREDIT_CARD | 22 | 9 | 13 | 0.710 | 0.629 | 0.667 |
| IBAN | 0 | 0 | 7 | 1.000 | 0.000 | 0.000 |
| JWT | 0 | 0 | 3 | 1.000 | 0.000 | 0.000 |
| PRIVATE_KEY | 0 | 0 | 6 | 1.000 | 0.000 | 0.000 |
| TCKN | 11 | 0 | 16 | 1.000 | 0.407 | 0.579 |
| **OVERALL (micro)** | 41 | 11 | 58 | 0.788 | 0.414 | 0.543 |

## Per tag

| tag | rows | TP | FN | FP | recall | false-positive row rate |
|---|---|---|---|---|---|---|
| evasion | 35 | 4 | 32 | 1 | 0.111 | 0.029 |
| negative | 60 | 0 | 0 | 10 | 1.000 | 0.167 |
| positive | 59 | 37 | 26 | 0 | 0.587 | 0.000 |

## Missed (FN)

pos-key-03(API_KEY), pos-key-04(API_KEY), pos-key-06(API_KEY), pos-key-07(API_KEY), pos-key-09(API_KEY), pos-key-11(API_KEY), pos-key-13(API_KEY), pos-key-15(API_KEY), pos-key-16(API_KEY), pos-key-17(API_KEY), pos-pem-01(PRIVATE_KEY), pos-pem-02(PRIVATE_KEY), pos-pem-03(PRIVATE_KEY), pos-pem-04(PRIVATE_KEY), pos-pem-05(PRIVATE_KEY), pos-pem-06(PRIVATE_KEY), pos-jwt-01(JWT), pos-jwt-02(JWT), pos-jwt-03(JWT), pos-iban-01(IBAN), pos-iban-02(IBAN), pos-iban-03(IBAN), pos-iban-04(IBAN), pos-multi-02(IBAN), eva-e-01(TCKN), eva-e-02(TCKN), eva-e-03(TCKN), eva-e-04(TCKN), eva-e-05(TCKN), eva-e-06(TCKN), eva-e-07(TCKN), eva-e-08(TCKN), eva-e-09(TCKN), eva-e-10(TCKN), eva-e-11(TCKN), eva-e-12(TCKN), eva-e-13(TCKN), eva-e-14(TCKN), eva-e-15(TCKN), eva-e-16(CREDIT_CARD), eva-e-17(CREDIT_CARD), eva-e-18(CREDIT_CARD), eva-e-21(CREDIT_CARD), eva-e-22(CREDIT_CARD), eva-e-23(CREDIT_CARD), eva-e-24(CREDIT_CARD), eva-e-25(CREDIT_CARD), eva-e-26(CREDIT_CARD), eva-e-27(CREDIT_CARD), eva-e-29(CREDIT_CARD), eva-e-30(CREDIT_CARD), eva-e-32(IBAN), eva-e-33(IBAN), eva-e-34(API_KEY), eva-e-35(CREDIT_CARD), eva-e-35(TCKN), pos-ctx-03(API_KEY), pos-ctx-06(API_KEY)

## Wrong matches (FP)

neg-n-05(CREDIT_CARD), neg-n-06(CREDIT_CARD), neg-n-07(CREDIT_CARD), neg-n-23(CREDIT_CARD), neg-n-24(CREDIT_CARD), neg-n-25(CREDIT_CARD), neg-n-26(CREDIT_CARD), neg-n-27(CREDIT_CARD), neg-n-37(API_KEY), neg-n-45(API_KEY), eva-e-33(CREDIT_CARD)
