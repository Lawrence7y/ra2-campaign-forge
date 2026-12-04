# R297W Card B Summary

Verdict: **H1**

The two PAD slot0 vptr immediates point to distinct vtables with distinct RTTI chains;
identical slot0 code-template family does not imply identical object type.

| vtable | vtable[-1] RTTI | symbol | slot0 |
|---|---|---|---|
| `007E5C24` | `007FF628` | `?$VectorClass@PAD` | `0049EFA0` |
| `007E5C04` | `007FF5F8` | `?$VectorClass@PAV?$DynamicVectorClass@PAD@@` | `0049EFF0` |

See `result.txt` for raw RTTI bytes, type descriptors, TSV cross-reference, controls and hashes.
