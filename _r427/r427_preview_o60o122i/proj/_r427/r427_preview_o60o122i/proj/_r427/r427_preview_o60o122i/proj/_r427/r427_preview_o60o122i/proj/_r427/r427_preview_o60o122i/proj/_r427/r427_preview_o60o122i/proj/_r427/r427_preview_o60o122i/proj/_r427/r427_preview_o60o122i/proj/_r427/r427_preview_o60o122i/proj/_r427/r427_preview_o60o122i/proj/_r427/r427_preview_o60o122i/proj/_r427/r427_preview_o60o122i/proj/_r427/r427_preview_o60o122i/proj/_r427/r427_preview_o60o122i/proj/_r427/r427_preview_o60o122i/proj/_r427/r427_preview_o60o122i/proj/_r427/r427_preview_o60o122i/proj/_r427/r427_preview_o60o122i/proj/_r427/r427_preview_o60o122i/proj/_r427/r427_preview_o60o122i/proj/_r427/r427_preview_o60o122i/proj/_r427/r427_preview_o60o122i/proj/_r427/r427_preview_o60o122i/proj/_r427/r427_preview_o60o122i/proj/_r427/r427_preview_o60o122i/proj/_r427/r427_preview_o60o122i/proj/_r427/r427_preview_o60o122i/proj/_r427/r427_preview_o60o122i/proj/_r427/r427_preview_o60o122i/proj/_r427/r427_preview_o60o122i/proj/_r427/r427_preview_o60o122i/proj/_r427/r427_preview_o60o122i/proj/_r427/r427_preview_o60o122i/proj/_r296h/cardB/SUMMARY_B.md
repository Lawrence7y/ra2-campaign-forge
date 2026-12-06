# R296h Card B Summary - accessor entry census

Role: exec, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free. Requested budget 80 turns; delivered in 5 turns, well under budget.

## Verdict

H2 is rejected in its entry-path form. The distinguishing observation is that both accessors have zero direct E8/E9 callers, zero operand-text references, zero immediate-address loads and zero true fall-through predecessors. H1 is supported for static entry: neither 0x7d06be nor 0x7d06e2 has any static-visible entry path in insn.tsv; entry must be out-of-image or via a computed address not present in the corpus.

The second half of H1 is only partly supported. The value written at 0x7d06d2 is not attributable to a statically visible caller because there are zero visible callers. However, inside the setter the written value is statically traceable to the first caller argument (caller_arg1 at [esp+4] on entry): pushes of esi and 0x9 shift that argument to [esp+0xc] at 0x7d06c6, the cdecl call at 0x7cd9f5 has a plain ret, and the pushed 0x9 is at [esp], not [esp+0xc]. The runtime value and caller identity remain unknown; no allocator or object-identity inference is made.

Note on address-adjacency census: each target has one address-plus-length predecessor, but both are control transfers away from the target (jmp 0x7d067c at 0x7d06bc, ret at 0x7d06e1), so neither is a true fall-through predecessor.

## Accessor entry tables

| Target | Direct call/jmp operand refs | Exact immediate operands | Operand text contains address | Register immediate loads | Address+length adjacent rows | True fall-through predecessors |
| --- | --- | --- | --- | --- | --- | --- |
| 0x7d06be | 0 | 0 | 0 | 0 | 1 (jmp 0x7d067c at 0x7d06bc) | 0 |
| 0x7d06e2 | 0 | 0 | 0 | 0 | 1 (ret at 0x7d06e1) | 0 |

No 6-row forward window was emitted because there are zero immediate-address loads into a register for either target, hence no register-indirect dispatch to inspect.

## Slot reference census

| Address | Instruction | Classification |
| --- | --- | --- |
| 0x7d06ca | mov esi, dword ptr [0xb782c8] | read |
| 0x7d06d2 | mov dword ptr [0xb782c8], eax | write |
| 0x7d06e2 | mov eax, dword ptr [0xb782c8] | read |
| 0x7d06e8 | mov eax, dword ptr [0xb782c8] | read |

Total 4 rows: 3 reads, 1 write, 0 other.

## Setter argument analysis

Setter body, 0x7d06be through 0x7d06e1, 13 of 13 expected rows present and contiguous:

| Address | Bytes | Instruction |
| --- | --- | --- |
| 0x7d06be | 56 | push esi |
| 0x7d06bf | 6a09 | push 9 |
| 0x7d06c1 | e82fd3ffff | call 0x7cd9f5 |
| 0x7d06c6 | 8b44240c | mov eax, dword ptr [esp + 0xc] |
| 0x7d06ca | 8b35c882b700 | mov esi, dword ptr [0xb782c8] |
| 0x7d06d0 | 6a09 | push 9 |
| 0x7d06d2 | a3c882b700 | mov dword ptr [0xb782c8], eax |
| 0x7d06d7 | e87ad3ffff | call 0x7cda56 |
| 0x7d06dc | 59 | pop ecx |
| 0x7d06dd | 8bc6 | mov eax, esi |
| 0x7d06df | 59 | pop ecx |
| 0x7d06e0 | 5e | pop esi |
| 0x7d06e1 | c3 | ret |

Stack reconstruction: on entry [esp] is the return address and [esp+0xc] is caller_arg3. After push esi and push 9, [esp+0xc] holds caller_arg1. The nearest preceding push is 0x7d06bf push 9, but it places 0x9 at [esp], not at [esp+0xc]. Callee 0x7cd9f5 is reached by a cdecl call and returns with plain ret at 0x7cda55; among 5 callee ret rows in the scanned window, 0 use immediate stack cleanup. Thus the value moved into eax at 0x7d06c6 and stored at 0x7d06d2 is caller_arg1. The value's runtime content and the caller's identity are not statically visible.

## PE anchors

| Anchor | File offset | 16 PE bytes | TSV byte column | Match | Plus-1 differs |
| --- | --- | --- | --- | --- | --- |
| 0x7d06be | 0x3d06be | 566a09e82fd3ffff8b44240c8b35c882 | 56 | true | true |
| 0x7d06c6 | 0x3d06c6 | 8b44240c8b35c882b7006a09a3c882b7 | 8b44240c | true | true |
| 0x7d06d2 | 0x3d06d2 | a3c882b700e87ad3ffff598bc6595ec3 | a3c882b700 | true | true |
| 0x7d06e2 | 0x3d06e2 | a1c882b700c3a1c882b70085c0740fff | a1c882b700 | true | true |
| 0x7d06e8 | 0x3d06e8 | a1c882b70085c0740fff742404ffd085 | a1c882b700 | true | true |

## Controls

- Positive setter body rows 0x7d06be to 0x7d06e1: all 13 present.
- Positive slot write row at 0x7d06d2: present.
- Positive PE bytes match TSV byte columns at all 5 anchors: true.
- Negative address+1 bytes differ from aligned anchor bytes at all 5 anchors: true.

## Hashes and reproducibility

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (matches expected).
- TSV rows: 1392706 (matches expected).
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (matches expected).
- Result body sha256: 6e41cc40c9684ac96125341111e12e42d6e7843878c357b3ab0ba1d33c52ed23 (sha256 over result.txt with the hash block excluded, computed by evidence.py before appending SECTION_8).
- result.txt file sha256: 6b4a812761ee7484ba67b51c2db6802293bce402cbb315c0768c48f4b675a3d2.
- Reproduce with: python3 _r296h/cardB/evidence.py > _r296h/cardB/result.txt.
- Turn count: requested 80, actual 5 including final verification.

All three output files contain LF only, zero CR bytes and zero backticks.
