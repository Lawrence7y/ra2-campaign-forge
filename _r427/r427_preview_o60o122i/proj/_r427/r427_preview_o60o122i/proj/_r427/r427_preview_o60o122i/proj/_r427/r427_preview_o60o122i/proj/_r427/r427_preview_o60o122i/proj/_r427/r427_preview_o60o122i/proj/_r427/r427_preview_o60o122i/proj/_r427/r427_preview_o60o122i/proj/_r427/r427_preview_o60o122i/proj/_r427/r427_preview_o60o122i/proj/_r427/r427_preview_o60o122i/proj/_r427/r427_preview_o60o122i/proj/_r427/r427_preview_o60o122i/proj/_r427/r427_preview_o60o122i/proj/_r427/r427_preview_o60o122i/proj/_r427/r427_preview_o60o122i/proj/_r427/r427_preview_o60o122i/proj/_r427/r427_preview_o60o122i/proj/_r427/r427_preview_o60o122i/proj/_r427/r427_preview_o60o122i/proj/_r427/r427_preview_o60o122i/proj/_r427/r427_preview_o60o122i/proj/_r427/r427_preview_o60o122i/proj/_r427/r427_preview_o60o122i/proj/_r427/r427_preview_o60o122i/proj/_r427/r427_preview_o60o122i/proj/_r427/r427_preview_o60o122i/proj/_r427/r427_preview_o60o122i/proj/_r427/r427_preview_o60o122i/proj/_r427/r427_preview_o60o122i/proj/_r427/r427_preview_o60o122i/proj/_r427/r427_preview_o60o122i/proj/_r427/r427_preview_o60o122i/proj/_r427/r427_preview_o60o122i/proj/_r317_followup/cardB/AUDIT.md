# R317FB Card B audit

Task: retry allocator 0x7c9442 upper chains and stack argument origin.
All measurements come from one invocation of evidence.py; see run_output.txt and evidence.json.

## Anchors

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 matches the card.
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e matches the card.
- ImageBase 0x400000; .text VA 0x1000, virtual size 0x3df38d, raw 0x1000, raw size 0x3e0000.
- Allocator window 0x7c9442..0x7c946d decoded; first ret at 0x7c946d. Direct call sites 0x7c8e1d bytes e820060000 and 0x7c943a bytes e803000000 both resolve to 0x7c9442.

## Bodies

- A_strict 0x7c8df0: push ebp / mov ebp,esp / push edi / string search / cld / pop edi / leave / ret at 0x7c8e16. The call is NOT in this body.
- A_tail 0x7c8e17: push 1; push dword ptr [esp+8]; call 0x7c9442; pop ecx; pop ecx; ret at 0x7c8e24.
- B_strict 0x7c93e8: push esi; loads esi from caller [esp+8]; conditional work; pop esi; ret at 0x7c942f. The call is NOT in this body.
- B_tail 0x7c9430: push dword ptr [0xb782c4]; push dword ptr [esp+8]; call 0x7c9442; pop ecx; pop ecx; ret at 0x7c9441.
- Consequence: the two calls are in separate tail routines immediately after separate strict routines, not one enclosing routine.

## Inbound callers

Raw E8 rel32 byte scan across .text versus capstone-validated E8 call instructions:

- 0x7c8df0: raw 12, validated 2 (0x401215, 0x401283). R321 positive control 0x401215 confirmed.
- 0x7c8e17: raw 2832, validated 207.
- 0x7c93e8: raw 8, validated 8.
- 0x7c9430: raw 6, validated 6.
- 0x7c9442: raw 2, validated 0 as instruction starts because both are inside tail blocks after a call.
- 0x7c9443 fake target: raw 0, validated 0. 0x7c946e unrelated: raw 1, validated 0.

Tail intersections are empty. A family union (0x7c8df0 plus 0x7c8e17) has 209 direct callers; B family union (0x7c93e8 plus 0x7c9430) has 14. Intersection is empty and no direct caller reaches both.

## Stack argument provenance

At entry to each tail routine, esp points at return address, so [esp+8] is the first stack argument. The two pushes execute before the call:

- A_tail: first dword at [esp] at call is immediate 1 from 0x7c8e17; second dword at [esp+4] at call is the value read from tail-entry [esp+8] at 0x7c8e19, i.e. tail caller arg0. The allocator argument tested at [esp+8] inside 0x7c9442 is therefore tail caller arg1 from entry [esp+12].
- B_tail: first dword at [esp] at call is dword [0xb782c4] from 0x7c9430; second dword at [esp+4] at call is the value read from tail-entry [esp+8] at 0x7c9436, i.e. tail caller arg1. The allocator [esp+8] is therefore tail caller arg2 from entry [esp+12].
- No mov write to [esp+8] occurs inside either strict body or either tail body. The final push source expressions differ: immediate 1 versus dword [0xb782c4].

Bounded 40-instruction lookback confirms 0x7c8e17 as the only constant-1 source hit before 0x7c8e1d and 0x7c9430 as the only 0xb782c4 hit before 0x7c943a. Global 0xb782c4 lies in .data RVA 0x7782c4, file offset 0x7782c4, beyond the 0x49a110-byte raw file: it is virtual-only zero-fill on disk, not a disk-backed constant. Fake global 0xb782c5 does not appear in any instruction operand in the body range.

## Verdict

H1 (one routine family, common caller, same source) is FALSE. H2 (distinct families, disjoint caller sets, different source expressions) is TRUE, with the caveat that the second pushed dword uses the same textual expression [esp+8] relative to each tail entry but resolves through disjoint caller sets and a different first pushed dword.

All eight controls PASS: both call signatures, ret boundaries, known caller 0x401215, fake target 0x7c9443, fake caller 0x401216, fake global 0xb782c5, and unrelated 0x7c946e.

## Scope

Static only. No gamemd.exe launch, no dynamic work, no writes outside _r317_followup/cardB. No R14, gate, board, ledger, lock, or FACT_INDEX files were modified.
