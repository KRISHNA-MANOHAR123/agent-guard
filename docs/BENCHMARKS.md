# Benchmarks (Synthetic Corpus v1.0)

Reproduce locally with:

```sh
npm run bench
```

## Measured Results

Executed on **2026-12-30** (`win32`, Node `v26.15.1`):

| Metric | Value |
|---|---|
| Corpus version | `1.0` |
| Total cases | `26` (`18` bad diffs, `8` clean diffs) |
| True positives (TP) | `18` |
| False positives (FP) | `0` |
| True negatives (TN) | `8` |
| False negatives (FN) | `0` |
| Precision | `1.0000` |
| Recall | `1.0000` |
| False-positive rate | `0.0000` |
| False-negative rate | `0.0000` |
| Elapsed time | `33.44 ms` |
| Heap used | `6.23 MB` |

## Methodology Caveat

This is a **small synthetic unit-level corpus** designed to verify regression coverage across Agent Guard's rules. Real-world pull requests contain novel secret formats, multi-file semantic refactors, and domain-specific test helpers, so real-world precision and recall will be lower. Do not cite these numbers as real-world detection accuracy.
