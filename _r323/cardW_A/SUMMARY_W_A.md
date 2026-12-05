# R323W Card A Summary

- corpus: _r281_lead/insn.tsv
- indirect call/jmp rows (excl direct 0x...): 27347 (call 26531, jmp 816)
- call/jmp classes: {"bare": 3800, "direct_hex": 83249, "mem_abs": 4212, "mem_reg": 19335}
- base-register sites: zero=4212 one=23132 two_or_more=3
- by base register: {"eax": 6963, "ebp": 725, "ebx": 1167, "ecx": 1587, "edi": 1521, "edx": 9980, "esi": 1186, "esp": 9}
- nearest-write peer literal: 0x665fe8=0 0x66607d=0
- nearest-write operand contains 0x7e4dd8: 0
- indirect operand text key-token rows: 1
- raw indirect bytes with LE peer literals: 0x665fe8=0 0x66607d=0
- strict parent body indirect rows: 0 (literal binds 0, vtable binds 0)
- near window indirect rows: 9 (literal binds 0, vtable binds 0)
- controls: fake 0x665fe9=0 fake 0x66607e=0 synthetic=PASS
- verdict: NO_BOUNDED_ROUTE

## Interpretation

Across all 27347 register-indirect call/jmp rows, decoded base-register provenance (nearest prior write of that register within the same ret-delimited body, at most four rows back) produced zero bindings to either peer constructor 0x665fe8 or 0x66607d, both as raw literals and as 0x7e4dd8 vtable-slot loads. The two peer addresses are themselves direct call sites to 0x477be0, and the 0x7e4dd8 stores in the parent body write [esi+offset] memory instead of a register within the provenance window of an indirect control-flow row. The separating observation is the complete absence of a bounded provenance binding, which selects the no-bounded-route explanation over the bounded-incoming-route explanation.

## Hygiene

- result.txt and SUMMARY_W_A.md are LF only, with zero CR bytes and zero backtick bytes.
- static evidence only: no gamemd.exe launch, no md.detail=True, no runtime resolution claimed.
