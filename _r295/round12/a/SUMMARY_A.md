# R295 round12 card A summary: internal callees and field offsets of shared slot functions

Role exec, family hy4, model work/cn:hy4flash-free. Static only. No gamemd.exe launch. No whole-text detail disassembly. No invariant-file writes. No backticks in any output file. Every number below was measured in one script run; result_a.txt is the complete stdout.

HELPER_VERDICT=H1

## Input integrity
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, PASS.
- Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines, PASS.
- ImageBase 0x400000, PASS. PE sections: .text 0x401000-0x7e038d, .rdata 0x7e1000-0x811074, .data 0x812000-0xb79be4, .rsrc 0xb7a000-0xb92128, .detour 0xb93000-0xb95718.
- Corpus stream passes: 3 (line count, boundary check, ret-end collection), each 1392706 lines, PASS.
- All eight target addresses and the negative-control address are corpus instruction boundaries, PASS.
- CONTROLS_OK.

## Method
For each address, a 4096-byte window was read through the PE section table. Capstone CS_MODE_32 with detail=True was applied only to these small per-function windows. The entry path was decoded linearly to its first ret/int3. Every direct branch destination inside that span was decoded as a separate bounded path to its first ret/int3. The reported function end is the largest ret address on any path that the corpus also marks as a ret instruction. The decoded instruction stream is the union of all paths sorted by address. No full-text detail disassembly was performed.

Instruction-boundary E8/E9 bytes were decoded with target VA = next instruction address plus signed displacement, and the target was classified by section. Byte-level E8/E9 occurrences that are not instruction boundaries were inventoried separately, split between bytes inside decoded instructions and bytes in the undecoded tail after function end. Memory operands were bucketed by base register and displacement, with ecx/edx-based operands marked this-pointer-relative.

## Verdict table

Function end is the final (not first) ret address. Byte window sha is SHA-256 of the exact raw bytes from function start through function end inclusive. Real E8/E9 calls lists decoded call address and target VA. Field displacements are the ecx/edx-relative displacements only. Counts are instruction counts.

| function | function end | byte window sha | real E8/E9 calls | field displacements | first-ret insn count | final-ret insn count |
|---|---|---|---|---|---:|---:|
| 0x5d05f0 | 0x5d0609 | 9d9e11fed0ab22caf4514ae7aedd8bddb1bf4010735e9fc7dc5845839e79bc54 | NONE | +0, +4 | 10 | 10 |
| 0x5d0660 | 0x5d066a | 7dc512d4c3ef72611295d826aef924f721e8cda91074fc320c3b9e8bae9fc015 | NONE | +4 | 4 | 4 |
| 0x5d06c0 | 0x5d06ca | 7dc512d4c3ef72611295d826aef924f721e8cda91074fc320c3b9e8bae9fc015 | NONE | +4 | 4 | 4 |
| 0x5d07e0 | 0x5d07ea | 7dc512d4c3ef72611295d826aef924f721e8cda91074fc320c3b9e8bae9fc015 | NONE | +4 | 4 | 4 |
| 0x5d07f0 | 0x5d0836 | baaa45d9f682573935b3b12c79a3b7c9079ad4ebfffd02cf91dc700d3f8fc3cb | NONE | +0, +4, +8 | 35 | 35 |
| 0x5d0ae0 | 0x5d0b13 | a5c3908c1a1fda8bc58ce9b1b9bffa78b5cec354e21751cac3ec1f69ab09847d | NONE | +0, +4, +8 | 26 | 26 |
| 0x5d0d40 | 0x5d0d73 | a5c3908c1a1fda8bc58ce9b1b9bffa78b5cec354e21751cac3ec1f69ab09847d | NONE | +0, +4, +8 | 26 | 26 |
| 0x5d1460 | 0x5d1493 | a5c3908c1a1fda8bc58ce9b1b9bffa78b5cec354e21751cac3ec1f69ab09847d | NONE | +0, +4, +8 | 26 | 26 |

## Why H1, not H2
- H2 requires at least one real E8 relative call to a shared helper inside one of the eight bodies. Zero instruction-boundary E8/E9 occurrences were decoded in any of the eight complete function streams. The real-call list is empty for all eight; the H2 precondition is not met.
- All 533 byte-level E8/E9 candidates in the eight 4KB windows are in the undecoded tail after function end, zero are inside decoded instructions and zero are at instruction boundaries. They are bytes of following code or padding, not call bytes belonging to these bodies. This is the central positive-versus-negative control: raw byte scanning alone would generate many false calls, boundary-aware decoding generates none.
- Field offsets are nonetheless recoverable from decoded operands, as H2 anticipated, but that alone does not satisfy H2 because its call clause is false. Under a strict reading of the card's either-or, H1 wins on the discriminating observation.

## Positive and negative controls
- Positive control 0x5d07f0 was decoded completely through 0x5d0836, 35 instructions, both branch paths included. It has no embedded call: known_embedded_call_target=NONE. Its byte window contains 59 tail-region E8/E9 candidates, all outside the function. Memory bases are eax, ecx, edx, esp; ecx/edx displacements are +0, +4, +8.
- Negative control 0x5d0611 was decoded through 0x5d0639, 18 instructions. It has exactly one instruction-boundary E8 call at 0x5d0626 to 0x7c8b3d, which maps to .text. This proves the boundary-aware call detector is sensitive to a genuine call in a nearby non-slot body. Its call pattern therefore differs from 0x5d07f0, which has zero calls.
- The call detector found 1 call in the negative control and 0 in the positive control, CTRL_CALL_PATTERN_DIFFERS PASS. The absence of calls in the eight targets is a measured structural property, not a detector failure.

## Field-accessor detail
- 0x5d05f0: loads the vector base from [ecx+4], the index from [esp+8], and the destination from [esp+4]; copies two dwords using [edx+ecx*8] and [edx+ecx*8+4] to [eax] and [eax+4]; saves and restores esi; returns 8. This-pointer-relative displacements are ecx+4, edx+0, edx+4.
- 0x5d0660, 0x5d06c0, 0x5d07e0 share one four-instruction template with identical 26-byte window hashes: mov eax,[ecx+4]; mov ecx,[esp+4]; mov eax,[eax+ecx*4]; ret 4. The only this-pointer offset is ecx+4; eax+0 is the dereference of the loaded vector data pointer.

## Comparison-helper detail
- 0x5d07f0: 35 instructions through final ret 0x5d0836. It loads argument count [eax+8] and this count [ecx+8], compares them, tests for zero, walks parallel 8-byte element arrays via [eax+4], [ecx+4], [eax], [edx+eax], [eax+4], [ecx], and returns 1 or 0 through two ret 4 paths at 0x5d0836 and 0x5d083f. No call.
- 0x5d0ae0, 0x5d0d40, 0x5d1460 share one 26-instruction template with identical 27-byte window hashes. They load [ecx+8] and [edi+8], compare, walk 4-byte elements via [ecx+4], [edi+4], [eax], [ecx+eax], and return 1 or 0 through two ret 4 paths. No call. This-pointer offsets are ecx+0, ecx+4, ecx+8; edi+4 and edi+8 are the argument vector's fields, and esp+16 is the stack argument.

## Artifacts
- evidence_a.py sha256 eb753c378388f18cb7028fba2cd25b17c671caf002bdc6674dd7598f6621b3dc
- result_a.txt sha256 436fc1c819f0ed8c57694ceffd89c651ad20fe2ab4d39181b295ff34838a9bed, 833 lines, LF only, ends CONTROLS_OK then DONE
- SUMMARY_A.md this file
