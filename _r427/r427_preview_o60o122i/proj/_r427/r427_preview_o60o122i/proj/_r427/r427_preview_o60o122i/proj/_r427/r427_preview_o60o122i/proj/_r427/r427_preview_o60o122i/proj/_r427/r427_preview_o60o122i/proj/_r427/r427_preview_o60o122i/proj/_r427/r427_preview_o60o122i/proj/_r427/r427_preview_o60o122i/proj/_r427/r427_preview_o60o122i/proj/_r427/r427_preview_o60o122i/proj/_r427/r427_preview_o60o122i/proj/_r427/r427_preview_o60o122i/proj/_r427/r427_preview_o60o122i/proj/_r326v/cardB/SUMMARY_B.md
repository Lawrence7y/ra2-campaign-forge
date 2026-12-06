R326V CARD B SUMMARY

Verdict: H1

Question: among the 160 genuine static mov stores found in R325U outside 0x5c0000 through 0x5c2000, when grouped by normalized destination operand, does any ret-bounded strict body also contain a register-indirect call or jmp whose base is loaded from that same destination slot.

Answer: H1. At least one store destination has an explicit same-body mov or lea into a register that is then used as the base of a register-indirect call or jmp, supporting a construction-to-dispatch chain by static operands. exact_match_count is 16, greater than zero.

Key counts
- retained store count: 160 (expected 160)
- distinct normalized destinations: 44
- distinct strict bodies: 85
- exact matches: 16
- near misses (base register matches but source operand differs): 2956
- cited PE anchors: 300, all_ok True

Per-vtable outside mov store counts (final source equals vtable)
- 0x7e1afc: 53 (expected 53)
- 0x7e1b04: 44 (expected 44)
- 0x7e4e78: 24 (expected 24)
- 0x7ea5f4: 31 (expected 31)
- 0x7ee184: 0 (expected 0)
- 0x7ee258: 0 (expected 0)
- 0x7ee370: 2 (expected 2)
- 0x7ee390: 6 (expected 6)
- fake vtable 0x7eafd exact-token hits: 0 (expected 0)

Exact matches by store and destination (body, load, indirect)
- store 0x58e16c vt 0x7e4e78 dest dword ptr [esp + 0x14], body 561392-562619; load 0x58df15 and 0x58e24f mov edx, dword ptr [esp + 0x14]; indirect calls at 0x58df22, 0x58e0ac, 0x58e25c, 0x58e4a3 using edx base.
- store 0x58f0e8 vt 0x7e4e78 dest dword ptr [esi], body 563586-563770; load 0x58f231 mov edx, dword ptr [esi]; indirect call 0x58f23a using edx base.
- store 0x59aa1f vt 0x7e4e78 dest dword ptr [esp + 0x54], body 577937-578280; load 0x59aaa2 mov edx, dword ptr [esp + 0x54]; indirect calls at 0x59aaaf and 0x59ac02 using edx base.
- store 0x5e52dc vt 0x7e1afc dest dword ptr [esp + 0x7c], body 683462-684865; load 0x5e529d mov eax, dword ptr [esp + 0x7c]; indirect calls at 0x5e541d, 0x5e544c, 0x5e57eb using eax base.
- store 0x66a9d6 and 0x66af05 vt 0x7e4e78 dest dword ptr [ebx], body 863849-866575; load 0x66b55e mov eax, dword ptr [ebx]; indirect call 0x66b560 using eax base.
- store 0x70960d vt 0x7e4e78 dest dword ptr [esp + 0x18], body 1088879-1089088; load 0x7096d7 mov edx, dword ptr [esp + 0x18]; indirect calls at 0x7096e4 and 0x70975d using edx base.

Corpus hashes (all matched expected)
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706, columns addr/bytes/mnemonic/operands
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000
- SYM sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

Controls
- store_count_160: True
- vtable_counts_match: True
- fake_vtable_zero: True
- hashes_match: True
- rows_match: True
- PE anchors all_ok: True
- result.txt CR bytes: 0, backtick bytes: 0

Method note: one streaming TSV pass in evidence.py, one bounded-PE-seek verification pass, all evidence emitted to result.txt in a single run. Strict body defined as maximal row range starting after a ret row and ending at the next ret row inclusive, using sorted TSV row order (ret variants present: ret 31057 rows, retf 25 rows; boundary rows use exact mnemonic ret). No gamemd.exe launch, no whole-text detail disassembly.

Scope: static operands only. No runtime claim, no object identity, no claim about whether an assignment executes.

Turn budget: requested 80, actual approximately 10 executor turns.
