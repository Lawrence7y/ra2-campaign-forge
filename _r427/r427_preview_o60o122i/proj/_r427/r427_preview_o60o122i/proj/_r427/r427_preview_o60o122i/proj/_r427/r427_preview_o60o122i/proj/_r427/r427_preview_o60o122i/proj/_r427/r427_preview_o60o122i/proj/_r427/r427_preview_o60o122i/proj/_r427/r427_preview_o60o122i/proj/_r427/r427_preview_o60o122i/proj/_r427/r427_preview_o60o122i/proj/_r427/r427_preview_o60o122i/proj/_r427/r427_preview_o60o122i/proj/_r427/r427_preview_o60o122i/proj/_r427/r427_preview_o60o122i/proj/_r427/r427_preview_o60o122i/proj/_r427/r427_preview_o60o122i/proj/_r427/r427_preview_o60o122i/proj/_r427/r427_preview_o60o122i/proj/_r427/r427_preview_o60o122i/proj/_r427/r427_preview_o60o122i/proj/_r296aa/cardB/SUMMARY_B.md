# R296AA Card B SUMMARY

VERDICT_B H1

Direct-call reachability of the two c706 writer families, computed from
one streaming pass over insn.tsv (1392706 rows):

- 0x7e5b88 family: 58 ret-bounded bodies, 0 body starts named by any
  direct call, 0 bodies entered by any direct call target.
- 0x7e5ba0 family: 52 ret-bounded bodies, 0 body starts named by any
  direct call, 0 bodies entered by any direct call target.
- Matched control (110 other c706 dword ptr [esi] writer bodies):
  0/110 starts named by direct calls, but 28/110 bodies entered by
  direct calls to an interior address.
- All six installer entries have zero exact direct-call operand hits.
- Control tokens 0x7e5b89 and 0x7e5ba1: zero hits.

Strongest observation: both writer families are entirely unreachable by
any direct call while the matched control is reached at interior entry
points, which is a family-exclusive activation asymmetry.

Missing evidence that would change the verdict: a dynamic call trace or
vtable-target cross-reference resolving which concrete caller dispatches
these writer bodies.

Hashes:
- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- result.txt sha256 c4028de649d3ac42988c0f3d1f826d4eca9dd9205993b3b707d94b6b56427120
