# R356 Card A SUMMARY

## Verdict

VERDICT H2

The 183 register-derived sites split across 53 normalized source patterns. The top pattern reaches 26 of 183 (0.142077), far below the 110/183 60 percent H1 threshold. The single stack-derived site uses a push dword ptr [ebp + 0x14] source form not seen in any register pattern. All emitted controls pass.

## Method and scope

Static evidence only. One bounded TSV streaming pass, one PE parse, one output emission. No gamemd.exe launch, no dynamic inference, no whole-text detail disassembly. The key argument rule is the R354 rule: the last push in the four corpus rows before the call carries the key. Reproduction is exact: 188 E8 call rows to 0x7ca090, forming 4 immediate, 183 register-derived, 1 stack-derived, 0 other.

For each of the 184 non-immediate sites, the script emits site address, exact call bytes, operand form, the nearest preceding write to that operand within the previous 16 corpus rows (or the final push itself for the stack site, marked key_push), and a normalized pattern. Normalization replaces small constants with IMM and concrete addresses with GLOBAL, preserving mnemonic and source register or stack form. Twenty-three of the 183 register sites have no preceding write inside the 16-row window and are emitted explicitly as pattern none.

## Hashes and provenance

TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e matches expected. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 matches expected. TSV physical lines 1392706, expected rows 1392706, parse failures 0, field failures 0. PE image base 0x400000. PE section table: .text VA 0x1000 VSIZE 0x3df38d RAWPTR 0x1000 RAWSIZE 0x3e0000; .rdata VA 0x3e1000 VSIZE 0x30074 RAWPTR 0x3e1000 RAWSIZE 0x31000; .data VA 0x412000 VSIZE 0x367be4 RAWPTR 0x412000 RAWSIZE 0x6c000; .rsrc VA 0x77a000 VSIZE 0x18128 RAWPTR 0x47e000 RAWSIZE 0x19000; .detour VA 0x793000 VSIZE 0x2718 RAWPTR 0x497000 RAWSIZE 0x3000.

Artifact hashes: evidence.py sha256 e5460c811e6da71229a56a482dc3f5387afcf927a632a66ff4248b79e472f5c6, result.txt sha256 2c533dced3b183874cf1428d701cad4c2fc7a00d784bc1c204b51214a064e18a.

## Counts

- E8 calls to target: 188
- Immediate: 4, register-derived: 183, stack-derived: 1, other: 0
- Distinct normalized patterns: 53 (including explicit none)
- Top pattern: lea eax, [eax + esi*IMM + IMM] at 26/183 = 0.142077
- Second-place: none at 23/183 = 0.125683
- H1 60 percent threshold would require 110 sites in one pattern; observed maximum 26
- Requested six registers: eax, ecx, edx, ebx, esi, edi; all register carriers include ebp and esp for the R354 class reconciliation

## Pattern table

Top patterns, emitted counts:

- lea eax, [eax + esi*IMM + IMM] 26
- none 23
- add edx, ecx 11
- lea edx, [eax + esi*IMM + IMM] 10
- lea ecx, [edx + eax*IMM] 10
- lea eax, [esp + IMM] 7
- add eax, IMM 7
- lea ecx, [ecx + eax*IMM] 6
- mov eax, dword ptr [esi+IMM] 5
- add eax, edx 4
- mov edx, dword ptr [esp+IMM] 4
- mov eax, dword ptr [esp+IMM] 4
- mov edx, dword ptr [esi+IMM] 4
- lea eax, [ecx + esi*IMM] 4
- lea ecx, [ecx + esi*IMM] 4

The remaining 38 patterns occur 3 or fewer times each. The complete 53-row table is in result.txt section 4.

## Second independent statistic

Mnemonic distribution by register, including explicit none for sites with no prior write in the window:

- eax 78 total: lea 48, add 14, mov 11, none 5
- ecx 40 total: lea 33, add 6, mov 1
- edx 42 total: lea 19, add 14, mov 8, none 1
- ebx 3 total: add 1, mov 1, none 1
- esi 4 total: add 1, mov 1, none 2
- edi 5 total: add 1, lea 1, none 3
- ebp 11 total: none 11
- esp 0 total
- Sum 183

Source distribution, immediate/global/register/other/none:

- eax 7/4/62/0/5
- ecx 1/0/39/0/0
- edx 1/1/39/0/1
- ebx 0/0/2/0/1
- esi 0/0/2/0/2
- edi 0/0/2/0/3
- ebp 0/0/0/0/11
- esp 0/0/0/0/0
- Totals 9/5/146/0/23

## Stack-derived site window

Site 0x7da295, call bytes e8f6fdfeff, final push dword ptr [ebp + 0x14]. Complete 16 preceding rows:

1. 007da262 66810effff or word ptr [esi], 0xffff
2. 007da267 66814efeffff or word ptr [esi - 2], 0xffff
3. 007da26d 53 push ebx
4. 007da26e ff75d8 push dword ptr [ebp - 0x28]
5. 007da271 ff75d4 push dword ptr [ebp - 0x2c]
6. 007da274 ff7508 push dword ptr [ebp + 8]
7. 007da277 50 push eax
8. 007da278 ff151c137e00 call dword ptr [0x7e131c]
9. 007da27e 8945e0 mov dword ptr [ebp - 0x20], eax
10. 007da281 66817efeffff cmp word ptr [esi - 2], 0xffff
11. 007da287 7419 je 0x7da2a2
12. 007da28e 66813effff cmp word ptr [esi], 0xffff
13. 007da28e 7512 jne 0x7da2a2
14. 007da290 57 push edi
15. 007da291 53 push ebx
16. 007da292 ff7514 push dword ptr [ebp + 0x14]

No preceding write to [ebp + 0x14] appears in the window. The emitted pattern is push dword ptr [ebp+IMM], sourced from the final push itself and marked key_push. This pattern does not equal any register-site pattern.

## Controls

- hash TSV PASS
- hash PE PASS
- TSV row count PASS
- parse failures zero PASS
- PE image base PASS
- R354 form counts PASS
- PE and TSV bytes agree at all 188 emitted call sites PASS
- fake target 0x7ca091 E8 call rows 0, negative control PASS
- site plus one fake control 188 of 188 non-matching, negative control PASS
- all real sites decode to target: positive control PASS
- controls all pass: True

No H3 condition: all controls pass and static rows are sufficient to decide. No H1: top pattern is 26 of 183, below 110. H2 is selected because distinct patterns exceed 20, no pattern reaches 60 percent, and the stack pattern differs from all register patterns.

## Turn accounting

Requested budget 80 turns. Actual main-session Bash or file-operation turns consumed for this card: 18. No overtime.
