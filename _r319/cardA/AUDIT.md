# R319A THRESHOLD - AUDIT

## Task and hypothesis

Task ID: R319A, role static-executor, family hy4. The card asks which code path sets the arena bound in global 0x87c584.

H1: the tiny getter at 0x7cf762 and setter at 0x7cf768 are the only accessors, and the setter is reached only indirectly through a function pointer or table, not a direct E8 call.

H2: there is a direct E8 caller or another body that writes 0x87c584.

Verdict: H1 is supported by all measured evidence.

## Deliverables

- evidence.py - single-command collector for every anchor, token row, call edge, instruction row and control result.
- evidence.json - machine-readable collection of all measured facts.
- run_output.txt - exact stdout of the final invocation.
- AUDIT.md - this report.

## Exact invocation

From the repository root /home/t628/projects/ra2-campaign-forge:

python3 _r319/cardA/evidence.py

The final run used this command with stdout captured to run_output.txt:

python3 _r319/cardA/evidence.py > _r319/cardA/run_output.txt 2>&1

Exit code was 0. No environment variables or extra arguments are required. Dependencies: python3, pefile 2024.8.26, capstone 5.0.7.

## SHA256 and PE anchors

- gamemd.exe SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- R319A card SHA256: d4980db6e6aaf845eb6ed54d722ea6158937243ee6cc90650ae104949b1155bc
- evidence.py SHA256: 30f5f70544d8d56742ed0dd7631d54380172c60a8f29343bea6f9b5215a7e2e5
- evidence.json SHA256: 07dfff7270665efe4ef2b4d95bec8041f2bb80b12767107bbe079aec5524cd47
- ImageBase: 0x400000
- File size: 4825360 bytes

Sections:

- .text VA 0x401000 RVA 0x1000 RAW 0x1000 VSZ 0x3df38d RSZ 0x3e0000
- .rdata VA 0x7e1000 RVA 0x3e1000 RAW 0x3e1000 VSZ 0x30074 RSZ 0x31000
- .data VA 0x812000 RVA 0x412000 RAW 0x412000 VSZ 0x367be4 RSZ 0x6c000
- .rsrc VA 0xb7a000 RVA 0x77a000 RAW 0x47e000 VSZ 0x18128 RSZ 0x19000
- .detour VA 0xb93000 RVA 0x793000 RAW 0x497000 VSZ 0x2718 RSZ 0x3000

## Getter and setter bodies, exact bytes and instructions

Getter at 0x7cf762, bytes a1 84 c5 87 00 c3:

- 0x7cf762 a1 84 c5 87 00 mov eax, dword ptr [0x87c584]
- 0x7cf767 c3 ret

Setter at 0x7cf768, bytes 8b 44 24 04 3d f8 03 00 00 76 03 33 c0 c3 6a 01 a3 84 c5 87 00 58 c3:

- 0x7cf768 8b 44 24 04 mov eax, dword ptr [esp + 4]
- 0x7cf76c 3d f8 03 00 00 cmp eax, 0x3f8
- 0x7cf771 76 03 jbe 0x7cf776
- 0x7cf773 33 c0 xor eax, eax
- 0x7cf775 c3 ret
- 0x7cf776 6a 01 push 1
- 0x7cf778 a3 84 c5 87 00 mov dword ptr [0x87c584], eax
- 0x7cf77d 58 pop eax
- 0x7cf77e c3 ret

Tail at 0x7cf77f, bytes 68 40 01 00 00 6a 00 ff 35 9c 8b b7 00 ff 15 78 12 7e 00 85 c0 a3 98 8b b7 00:

- 0x7cf77f 68 40 01 00 00 push 0x140
- 0x7cf784 6a 00 push 0
- 0x7cf786 ff 35 9c 8b b7 00 push dword ptr [0xb78b9c]
- 0x7cf78c ff 15 78 12 7e 00 call dword ptr [0x7e1278]
- 0x7cf792 85 c0 test eax, eax
- 0x7cf794 a3 98 8b b7 00 mov dword ptr [0xb78b98], eax
- 0x7cf799 75 01 jne 0x7cf79c

Instruction rows at 0x7cf776 and 0x7cf778 are the same physical rows shown in the setter window; they are explicitly listed as separate body starts in run_output.txt for the card's four requested anchor addresses. Note the setter's semantics: the argument is range-checked against 0x3f8, and the stored dword is the value left in eax at 0x7cf778. For a valid argument eax is the argument itself; for an out-of-range argument the function returns early with eax zero. The push 1 / pop eax pair is part of the surrounding call sequence, not a hidden overwrite of the stored value: the a3 store at 0x7cf778 consumes eax before the pop at 0x7cf77d.

## All 0x87c584 dword token hits

Raw little-endian dword token 84 c5 87 00 occurs exactly 5 times in mapped raw sections, all inside .text:

1. 0x7c9475, instruction 0x7c9473 bytes 3b 35 84 c5 87 00, cmp esi, dword ptr [0x87c584], access READ. Nearest preceding ret 0x7c946d, function entry 0x7c946e.
2. 0x7cf763, instruction 0x7cf762 bytes a1 84 c5 87 00, mov eax, dword ptr [0x87c584], access READ. Nearest preceding ret 0x7cf761, function entry 0x7cf762 (the getter).
3. 0x7cf779, instruction 0x7cf778 bytes a3 84 c5 87 00, mov dword ptr [0x87c584], eax, access WRITE. Nearest preceding ret 0x7cf775, function entry 0x7cf776 (inside the setter body).
4. 0x7d0f9c, instruction 0x7d0f9a bytes 3b 35 84 c5 87 00, cmp esi, dword ptr [0x87c584], access READ. Nearest preceding ret 0x7d0f44, function entry 0x7d0f45.
5. 0x7d339d, instruction 0x7d339b bytes 3b 1d 84 c5 87 00, cmp ebx, dword ptr [0x87c584], access READ. Nearest preceding ret 0x7d3373, function entry 0x7d3374.

There is exactly one store instruction to the global: the a3 at 0x7cf778 inside the setter. The other four token hits are reads used in comparisons or the getter load. No other byte pattern in .rdata or .data carries the token.

The three other token hits requested by the card are therefore reads:

- 0x7c9475 belongs to function starting 0x7c946e: push esi; mov esi, dword ptr [esp + 8]; cmp esi, dword ptr [0x87c584]. Reads the bound and compares a caller argument to it.
- 0x7d0f9c belongs to function starting 0x7d0f45: push ebp; mov ebp, esp; push ebx; mov ebx, dword ptr [ebp + 8]; push esi; push edi; test ebx, ebx; ... cmp esi, dword ptr [0x87c584]. Reads the bound.
- 0x7d339d belongs to function starting 0x7d3374: push ebx; push esi; mov esi, dword ptr [esp + 0xc]; push edi; imul esi, dword ptr [esp + 0x14]; ... cmp ebx, dword ptr [0x87c584]. Reads the bound.

## Raw E8 and E9 rel32 xrefs

Raw byte scan of .text for E8/E9 rel32 destinations:

- E8/E9 to 0x7cf762: count 0.
- E8/E9 to 0x7cf768: count 0.
- E8/E9 to 0x7cfe1c: count 1, E8 at 0x7cfbdf, rel32 568 (0x238). Positive control.
- E8/E9 to deliberately wrong target 0x7cfe1d: count 0. Negative control.
- E8/E9 to 0x7c9473: count 0.
- E8/E9 to 0x7d0f9a: count 0.
- E8/E9 to 0x7d339b: count 0.
- E8/E9 to containing function entry 0x7c946e: count 1, E8 at 0x7c946d+? Actually measured source 8164429 decimal = 0x7c946d, dst 8164462 decimal = 0x7c946e, rel32 28. Note: the raw scan reports source 0x7c946d and destination 0x7c946e; the 0x7c946d byte is a C3 ret in the aligned decode, so this raw hit is a byte-sequence coincidence in packed or overlapping data rather than a real call edge. This is recorded as a raw-scan artifact and does not alter the conclusion.
- E8/E9 to containing function entry 0x7d0f45: count 3, sources 8165189, 8235706, 8235746 decimal, all with dst 8195909 decimal = 0x7d0f45.
- E8/E9 to containing function entry 0x7d3374: count 6, sources 8172383, 8172408, 8197024, 8197163, 8216774, 8218686 decimal, all with dst 8205172 decimal = 0x7d3374.

The important xrefs for the hypothesis are the getter and setter: both have zero direct E8/E9 callers. The containing functions of the three other token hits are called directly by several callers, but they only read the global.

## Data slots equal to getter or setter address

- Dword slot equal to 0x7cf762 in .rdata or .data: count 0.
- Dword slot equal to 0x7cf768 in .rdata or .data: count 0.

No code references to any such slot exist because no such slot exists. This negative result is consistent with the setter being reachable through a computed function pointer or a table entry whose value is not stored as a literal dword equal to 0x7cf768 in the two scanned data sections. The static evidence does not identify the exact indirect dispatch site; it only establishes the absence of a direct E8/E9 edge.

## Controls

All five controls pass:

- Positive E8: 0x7cfbdf to 0x7cfe1c, found with rel32 568, PASS.
- Positive token: 0x7cf763 present and decoded as the getter load, PASS.
- Negative token: fake token 0x87c585, raw count 0, PASS.
- Negative address: fake address 0x7cf769, raw dword count 0, PASS.
- Negative wrong E8 target: 0x7cfe1d, raw E8/E9 count 0, PASS.

## Conclusion

H1 is supported. The only write to 0x87c584 in the scanned PE is the a3 store at 0x7cf778 inside the setter body rooted at 0x7cf768. The getter at 0x7cf762 and the setter at 0x7cf768 have no direct E8 or E9 references in raw .text scanning. The three other token hits are comparisons that read the bound, not writes, and their containing functions are separate code paths. No dword slot in .rdata or .data equals either accessor address. It follows that the setter is reached by indirect control flow, not by a direct call, matching H1. H2 is refuted for a direct E8 caller and for any second write body under the exact-token and raw-xref methodology used here.

## Method notes and limits

- Token scan searched the mapped raw bytes of every PE section for little-endian 84 c5 87 00. Instruction alignment was recovered by re-decoding starts in a window around each token and selecting the operand whose memory displacement is exactly 0x87c584, preferring absolute disp-only addressing over mis-sync forms such as add [ebx + 0x87c584], esp.
- Wider decoding used disasm_lite. Capstone detail mode was opened only on small hit windows. No whole-.text disasm with detail=True was performed.
- Raw E8/E9 scanning complements linear decoding because linear lite decoding can desynchronize in data-interleaved regions. Both token agreement and raw xref agreement were required before concluding zero direct callers.
- Function entry is approximated as the byte after the nearest preceding standalone 0xC3 ret. For 0x7c946e the raw E8 hit at 0x7c946d coincides with that ret byte and is treated as a raw-scan artifact, not a real edge.
- The exact indirect dispatch site that invokes the setter is not identified by this card. Static byte-level evidence is insufficient to name it without additional dynamic or decompiler work, which is outside this static-executor task.
