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
| 12 | 17 | 51 | 79 | 89 | 95 | 103 | 105 | 106 |
| 13 | 31 | 100 | 157 | 177 | 187 | 204 | 211 | 213 |
| 14 | 62 | 202 | 314 | 353 | 375 | 407 | 423 | 428 |
| 15 | 128 | 416 | 635 | 712 | 753 | 816 | 850 | 860 |
| 16 | 265 | 853 | 1284 | 1436 | 1519 | 1645 | 1707 | 1729 |
| 17 | 555 | 1740 | 2601 | 2909 | 3070 | 3310 | 3422 | 3480 |

Sparse binary secrets with Hamming weight `h`:

| logn \ h | 32 | 64 | 128 | 192 | 256 | 512 | 1024 | 2048 |
| -------- | --: | --: | --: | --: | --: | --: | --: | --: |
| 12 | err\* | 49 | 77 | 88 | 93 | 102 | 105 | 105 |
| 13 | 28 | 97 | 154 | 174 | 185 | 202 | 211 | 213 |
| 14 | 58 | 198 | 309 | 350 | 371 | 405 | 422 | 427 |
| 15 | 124 | 405 | 626 | 708 | 748 | 813 | 848 | 859 |
| 16 | 261 | 841 | 1272 | 1432 | 1510 | 1640 | 1702 | 1728 |
| 17 | 547 | 1726 | 2584 | 2902 | 3052 | 3300 | 3412 | 3475 |

Each cell is the largest `logq`, with `q = 2^logq` the largest attacked modulus, such that every attack of the estimators below costs at least 128 bits at that `logq`, and the next `logq` has an attack below 128 bits. Integer `logq` from 15 to the upper bound were searched. `--`: the lower bound already fails. `>=U`: the upper bound `U` meets the target. Empty: not computed.

\* An estimator failed on this cell, so it has no result. Its error is in `results.json`.

- Ring dimension `n = 2^logn`. Error: discrete Gaussian, `sigma = 3.2`. Samples: unlimited.
- `ternary`: uniform on {-1, 0, 1}.
- `binary`: uniform on {0, 1}.
- `gaussian`: discrete Gaussian with `sigma = 3.2`, like the error.
- Sparse ternary: `h` coefficients in {-1, 1} with random signs, the rest 0.
- Sparse binary: `h` coefficients equal to 1, the rest 0.
- Profile `matzov`: cost model MATZOV, shape model GSA, backends malb, tabog, pulles.
- `TabOg/mlwe-hybrids` revision `tabog=sha256:9cd953980e7397cae15859b2c6848da6b72c19708f953701d995291036a153ed|malb=sha256:cad00a3d86ec62732a7c71c67cfbb88bf24847937986eb50bdeb4ee391eb671a`.
- `ludopulles/lattice-estimator` revision `pulles=sha256:b79603978aa0da2bfe604d095bd0995b97c50ef4a67335968f4b3086e151e445|estimator=sha256:141682b2d9a8419c86b0380af7505b47063278b122e7305e2b51106cd8d54856`.
- `malb/lattice-estimator` revision `sha256:2df7ad970868a9e71de69679c5c934f49a2dbfa20b16953a1684c31d3fb67044`.
- `TabOg/mlwe-hybrids` runtime: fpylll 0.6.4, sage 10.10, scipy 1.18.1.
- `ludopulles/lattice-estimator` runtime: fpylll 0.6.4, sage 10.10, scipy 1.18.1.
- `malb/lattice-estimator` runtime: fpylll 0.6.4, sage 10.10, scipy 1.18.1.
