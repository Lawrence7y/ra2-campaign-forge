# R297T Static main attack evidence: calibrated indirect-reference census and slot0 vptr install direction

Round R297T, static binary main attack on gamemd.exe. Two questions were answered. Q1: after R297S calibrated zero direct e8 callers for the 12 ret-bounded bodies that store vtable head 0x7e5bc4, do any of those bodies have indirect call or jump references, or any operand-text references, in the decoded corpus? Q2: are the four canonical PAD slot0 entries 0x49ee10, 0x49f040, 0x49eff0 and 0x49efa0 true function entries, and do their bodies install base-class vtables distinct from their own?

Corpus: _r281_lead/insn.tsv, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows. PE: ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000. Symbols: out/reverse/symbols.json, sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, 988 classes. All numbers were measured before writing. No gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edits.

## Verdicts

Q1 verdict H2. The 12 body entries 0x49db6a, 0x5a6502, 0x5a82d2, 0x6263cd, 0x626791, 0x626998, 0x626aac, 0x626c5e, 0x626d97, 0x627017, 0x62716a and 0x697097 have zero computed-target e8 callers, zero operand-text call rows, zero operand-text jmp rows, zero indirect call rows and zero indirect jmp rows. The only operand-text reference to any body entry is 0x49db2a jne 0x49db6a, classified separately as a branch and not counted as a call. All twelve plus-one fake body entries have zero references.

Q2 verdict H2. All four slot0 entries are true function entries by the static prologue criteria: each starts with push esi and has a 24-row ret-bounded slice containing one c706 immediate-to-memory store to dword ptr [esi]. The stores are 0x49ee16 writes 0x7e5c24, 0x49f046 writes 0x7e5c04, 0x49eff6 writes 0x7e5c04 and 0x49efa6 writes 0x7e5c24. With symbols.json bases, 0x49ee10 and 0x49f040 install a base-class vtable different from their own, while 0x49eff0 and 0x49efa0 store their own vtable. The claim that all four are base installs is refuted.

## Controls

- E8 detector positive control: 2832 computed calls to 0x7c8e17; fake target 0x7c8e18 has zero.
- Operand-text positive control: 13 hits for 0x7e5bc4; fake 0x7e5bc5 has zero.
- Indirect-row positive control: 23542 rows with call or jmp and operand beginning dword ptr; first hit at 0x4012ef call dword ptr [edx + 0x14].
- Plus-one body controls: 12 fake entries all zero.
- Slot0 fake controls: 0x49ee11, 0x49f041, 0x49eff1, 0x49efa1 all zero references and zero store anchors.
- PE byte controls: slot0 and vptr-store instructions match TSV bytes; vptr-store plus-one bytes differ. Eleven NOP-fill body entries have plus-one byte 0x90 equal to the entry byte, and the executor reports this explicitly rather than claiming a difference.
- RTTI chain controls: for vtables 0x7e5bc4, 0x7e5be4, 0x7e5c04 and 0x7e5c24, vtable minus 4 is COL, COL plus 12 is TD, TD plus 8 gives the MSVC inline name, and seven PE slots equal the JSON vfuncs.

## Free executor cards

Task 1636, provider magpie-anthropic, model work/cn:hy4flash-free, role exec, requested 80 turns, actual 27 turns and 635 seconds, reported OVERTIME 10.58 min versus 8 min budget, delivered _r297/indirect/evidence.py, result.txt and SUMMARY_A.md. Final artifact hashes: evidence.py 96f6a7577e81e128f0c16263196d4069e1f9cfa22955f6f0118312e23cc4749b, result.txt 13f82c77bc6e90d5be79af9f5f6656472680bc2f7c2882830fdf6f6f13b3228c. Result has 139 LF, 0 CR and 0 backticks.

Task 1637, provider magpie-anthropic, model work/cn:hy4flash-free, role exec, requested 80 turns, actual 11 turns and 247 seconds, no OVERTIME, delivered _r297/slot0/evidence.py, result.txt and SUMMARY_B.md. Final artifact hashes: evidence.py 7cd88a2b6dd213cd5e84fdaf60f48d081f3d7460beed328d2300beb5c1d6fdd2, result.txt 42e7c56f59b8a6218dc5241a36cd12fc57cc9b1699a8c1af1ff950855e7a3965, SUMMARY_B.md ba597f0675d469295e3bb8951bde052901bef8bb187acc4e1b34b7018966add4. Result has 221 LF, 0 CR and 0 backticks.

## Lead rule-D recomputation

The lead script _r297/lead/lead_recompute_r297T.py independently recomputed corpus hashes, 1392706 rows, the 2832-call and 13-hit positive controls, fake zero controls, 23542 indirect rows, 12-body zero call and zero jmp census, one branch hit, PE bytes at body anchors, four slot0 prologues, four vptr stores, six RTTI chains with seven slots each and plus-one controls. Final run: 135 of 135 PASS, 0 FAIL. A separate artifact hash check passed 5 of 5 after both executors finished writing. The lead script output is _r297/lead/lead_recompute_r297T.txt.

## Gate state and scope

Gate before and after artifact writes returned rc=1 with two unchanged FAIL classes: C16 hollowed sections 348 and 350, and C16b 86 unpinned sections. No gate or FACT_INDEX files were edited. Runtime object identity, heap state, allocation success, callback identity and dynamic dispatch targets are not inferred. The indirect-reference result is limited to decoded call, jmp and branch rows in the corpus; it does not prove the absence of runtime indirect reachability through vtables.
