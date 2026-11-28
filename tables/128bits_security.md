# Ciphertext modulus table for 128 bits of security

Ternary, binary, and Gaussian secrets:

| logn \ secret | ternary | binary | gaussian |
| -------- | --: | --: | --: |
| 12 | 106 | 105 | 108 |
| 13 | 214 | 213 | 216 |
| 14 | 430 | 430 | 432 |
| 15 | 868 | 867 | 870 |
| 16 | 1746 | 1746 | 1748 |
| 17 | 3522 | 3521 | 3524 |

Sparse ternary secrets with Hamming weight `h`:

| logn \ h | 32 | 64 | 128 | 192 | 256 | 512 | 1024 | 2048 |
| -------- | --: | --: | --: | --: | --: | --: | --: | --: |
| 12 | 19 | 57 | 85 | 96 | 100 | 104 | 105 | 106 |
| 13 | 37 | 112 | 167 | 186 | 196 | 208 | 211 | 213 |
| 14 | 77 | 227 | 332 | 367 | 387 | 415 | 424 | 428 |
| 15 | 162 | 464 | 665 | 737 | 771 | 826 | 851 | 861 |
| 16 | 342 | 954 | 1345 | 1475 | 1545 | 1651 | 1707 | 1730 |
| 17 | 744 | 1963 | 2721 | 2982 | 3101 | 3315 | 3423 | 3480 |

Sparse binary secrets with Hamming weight `h`:

| logn \ h | 32 | 64 | 128 | 192 | 256 | 512 | 1024 | 2048 |
| -------- | --: | --: | --: | --: | --: | --: | --: | --: |
| 12 | err\* | 53 | 82 | 93 | 99 | 103 | 105 | 105 |
| 13 | 31 | 106 | 161 | 182 | 193 | 206 | 212 | 213 |
| 14 | 67 | 216 | 323 | 361 | 381 | 413 | 423 | 427 |
| 15 | 146 | 446 | 653 | 726 | 761 | 821 | 849 | 860 |
| 16 | 321 | 923 | 1323 | 1460 | 1529 | 1643 | 1702 | 1728 |
| 17 | err\* | 1909 | 2683 | 2956 | 3081 | 3304 | 3414 | 3477 |

Each cell is the largest `logq`, with `q = 2^logq` the largest attacked modulus, such that every attack of the estimators below costs at least 128 bits at that `logq`, and the next `logq` has an attack below 128 bits. Integer `logq` from 15 to the upper bound were searched. `--`: the lower bound already fails. `>=U`: the upper bound `U` meets the target. Empty: not computed.

\* An estimator failed on this cell, so it has no result. Its error is in `results.json`.

- Ring dimension `n = 2^logn`. Error: discrete Gaussian, `sigma = 3.2`. Samples: unlimited.
- `ternary`: uniform on {-1, 0, 1}.
- `binary`: uniform on {0, 1}.
- `gaussian`: discrete Gaussian with `sigma = 3.2`, like the error.
- Sparse ternary: `h` coefficients in {-1, 1}, `h // 2` of them equal to 1, the rest 0.
- Sparse binary: `h` coefficients equal to 1, the rest 0.
- Profile `matzov`: cost model MATZOV, shape model GSA, backends malb, tabog.
- `TabOg/mlwe-hybrids` revision `tabog=sha256:4fb6984f9b74205bb5e54a14b82384992658b852c386295eeb84a63c27894a9d|malb=sha256:3f1038a9149550174e6ed87ca1df1f7221f2367fd62490372646cc053012a6e2`.
- `malb/lattice-estimator` revision `sha256:0f0db5cc3cb255b8ccb7e02a1e3c00e54c1da46c21165b883b6a4ca4991fb896`.
