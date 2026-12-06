# R327W CARD B SUMMARY: load-before-store vtable candidates

Final verdict: H2. None of the seven load-before-store pairs has a nearest prior same-slot write that is a vtable store. The later vtable store cannot be used as evidence that it feeds the register-indirect call. No runtime claim, no object identity, and no claim that any store executes at runtime is made.

## Question and method

Question: among the 16 exact dest-to-base matches in R326V, do the seven cases where the load VA is numerically less than the store VA represent a genuine construction-to-dispatch sequence under row order, or are they stale reads or reads of an earlier initialized value that cannot be attributed to the later store?

Method: one Python script streams insn.tsv once, keeps only the four address windows containing the cited bodies, identifies the 160 vtable stores from decoded TSV rows with source values in the eight known vtable constants, reconstructs ret-bounded bodies from ret rows, and uses capstone with detail enabled only on individual decoded instructions in the cited bodies. For each pair the script prints the store, load and indirect TSV rows with bytes, mnemonic and operands, asserts those bytes equal the PE prefix at VA minus 0x400000, finds the nearest prior write to the exact normalized destination operand before the load using decoded write-target analysis for mov, movzx, movsx, lea, xchg, pop and arithmetic destinations, and prints every instruction from the nearest prior write through the load and from the load through the indirect call with ret and unconditional-jmp markers.

Classification: PRIOR_VTABLE if the nearest prior same-slot write is one of the 160 vtable stores to that destination; PRIOR_OTHER if it is a non-vtable write to the same destination; NONE if no prior same-slot write exists in the body. Only PRIOR_VTABLE supports H1.

## Per-pair table: seven load-before-store pairs

| id | store VA | load VA | indirect VA | destination | nearest prior same-slot write | prior bytes | class | supports H1 |
|----|----------|---------|-------------|-------------|-------------------------------|-------------|-------|-------------|
| 1 | 0x58e16c | 0x58df15 | 0x58df22 | dword ptr [esp + 0x14] | 0x58dd98 mov dword ptr [esp + 0x14], 0x7e3890 | c744241490387e00 | PRIOR_OTHER | no |
| 2 | 0x58e16c | 0x58df15 | 0x58e0ac | dword ptr [esp + 0x14] | 0x58dd98 mov dword ptr [esp + 0x14], 0x7e3890 | c744241490387e00 | PRIOR_OTHER | no |
| 3 | 0x58e16c | 0x58df15 | 0x58e25c | dword ptr [esp + 0x14] | 0x58dd98 mov dword ptr [esp + 0x14], 0x7e3890 | c744241490387e00 | PRIOR_OTHER | no |
| 4 | 0x5e52dc | 0x5e529d | 0x5e541d | dword ptr [esp + 0x7c] | 0x5e526c mov dword ptr [esp + 0x7c], ebp | 896c247c | PRIOR_OTHER | no |
| 5 | 0x5e52dc | 0x5e529d | 0x5e544c | dword ptr [esp + 0x7c] | 0x5e526c mov dword ptr [esp + 0x7c], ebp | 896c247c | PRIOR_OTHER | no |
| 6 | 0x5e52dc | 0x5e529d | 0x5e57eb | dword ptr [esp + 0x7c] | 0x5e526c mov dword ptr [esp + 0x7c], ebp | 896c247c | PRIOR_OTHER | no |
| 7 | 0x66a9d6 | 0x66b55e | 0x66b560 | dword ptr [ebx] | 0x66af0b mov dword ptr [ebx], 0x7e4dd8 | c703d84d7e00 | PRIOR_OTHER | no |

Counts for the seven: PRIOR_VTABLE=0, PRIOR_OTHER=7, NONE=0. Pair 7 has four prior same-slot writes before the load, but the nearest is 0x66af0b and writes 0x7e4dd8, which is not one of the eight vtable constants; 0x66af0b is also later than the cited store 0x66a9d6.

## Comparison rows, excluded from the seven

| id | store VA | load VA | indirect VA | nearest prior same-slot write | class |
|----|----------|---------|-------------|-------------------------------|-------|
| C1 | 0x66af05 | 0x66b55e | 0x66b560 | 0x66af0b mov dword ptr [ebx], 0x7e4dd8 | PRIOR_OTHER |
| C2 | 0x70960d | 0x7096d7 | 0x7096e4 | 0x70960d mov dword ptr [esp + 0x18], 0x7e4e78 | PRIOR_VTABLE |

C2 is a store-before-load pair and is the control that shows the classifier does detect a prior vtable store when one exists; it is not counted among the seven load-before-store pairs.

## Controls

| control | result |
|---------|--------|
| TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e | PASS |
| PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | PASS |
| PE image base 0x400000 | PASS |
| TSV rows 1392706, malformed 0 | PASS |
| 160 vtable stores, 44 distinct destinations | PASS |
| Cited PE anchors 27, failures 0 | PASS |
| Load-before-store count 7, exact set | PASS |
| result.txt zero CR bytes and zero backtick characters | PASS |
| evidence.py zero CR bytes and zero backtick characters | PASS |

## Files and budget

evidence.py: _r327w/cardB/evidence.py
result.txt: _r327w/cardB/result.txt (2410 lines)
SUMMARY_B.md: _r327w/cardB/SUMMARY_B.md

Requested turns: 80. Actual tool turns used: about 23 including this summary. No gamemd.exe launch, no whole-text detail disassembly, no modification outside _r327w/cardB/.
