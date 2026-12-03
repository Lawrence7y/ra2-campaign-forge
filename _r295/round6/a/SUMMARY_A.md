# R295 Round6 Card A Summary

## Verdict: H1 - same shared operand with static role evidence

No runtime identity claims are made. All conclusions below are from static disassembly and byte-level reconstruction.

## Evidence

### Task 1 - call site decode (0x5d7655..0x5d76ae)

25 instructions decoded with detail. The push sequence into each call:

- 0x5d766b E8 20f7f4ff -> 0x526d90: pushes at 0x5d7661 ecx, 0x5d7662 esi, 0x5d7663 edx (3 stack args, plus ECX via lea at 0x5d7664).
- 0x5d76a9 E8 5215f5ff -> 0x528c00: pushes at 0x5d769a eax, 0x5d769f ecx, 0x5d76a0 edx, 0x5d76a1 esi (4 stack args, plus ECX via lea at 0x5d76a2).

Note: the preceding 0x5d7653 jmp skips over 0x5d7655 and re-enters the loop at 0x5d7659, so the mov at 0x5d7655 executes on first fallthrough only; each subsequent loop iteration uses the esi value retained from that execution.

### Task 2 - callee function bodies

- 0x526d90: 84 instructions, range 0x526d90..0x526e6f, ends ret 0xc (3 stack args confirmed). 6 direct E8 calls: 7b5440, 4a1de0 (string ctor), 52b600, 52b620, 52b430, 7b4630. 0 FF indirect. Iterates a linked structure with an index/count from the third argument (ebp loaded from [esp+0x20], decremented at 0x526e4d, loop back 0x526e52), and returns a pointer (eax). Role: INI-enumeration-like.
- 0x528c00: 146 instructions, range 0x528c00..0x528dbd, ends ret 0x10 (4 stack args confirmed). 11 direct E8 calls: 7b5440 x3, 4a1de0 x2 (string ctor), 52b4f0, 52b170, 52b600, 52b620, 52b390, 7b48d0. 0 FF indirect. Performs string construction and lookup on a structure reached from [ebp+4]/[ebp+8], returning a pointer in eax. Role: INI-string-retrieval-like.
- symbols.json has no hit at either start address (the file indexes classes/vfuncs, not these local code addresses).

### Task 3 - caller scan

E8 candidates anchored on opcode bytes and confirmed by disasm_lite decode (a naive single linear sweep from .text start drifts out of x86 alignment over ~1.8 MB and lands nowhere near the target calls, so it was replaced; raw bytes alone were not used as the only evidence):

- callers of 0x526d90: 3, at 0x5cf479, 0x5d766b, 0x76caab.
- callers of 0x528c00: 67, first 30 listed in result.txt, including 0x5d76a9.

### Task 4 - saved-edx provenance

- Prologue 0x5d759a: mov dword ptr [esp+0x6c], edx.
- 0x5d7655: mov esi, dword ptr [esp+0x6c].
- push esi at 0x5d7662 (before call 526d90) and at 0x5d76a1 (before call 528c00).
- No esi write between the two pushes; the next mov esi,eax is at 0x5d76b2, after both calls. A single shared operand value reaches both callees.

### Task 5 - controls

- Positive: 0x7b4630 bytes 53568b74240c8bd9 PASS; 0x5d766b bytes e820f7f4ff PASS.
- Negative: fabricated address 0x59999999 outside .text, 0 callers; pattern deadbeef, 0 decode matches in target windows and not present in file.

## Hashes

- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Script sha256: 5d864cfe5cfa2698056569a6e86762fd0bc37210bebad730d8bfcb2ca9bbccc4
- Stdout body sha256: 7d7ffb1b5c43e1beb0302a845e3571b96465f3d2278773ff0be7e1cbca786a70

## Artifacts

- Script: _r295/round6/a/evidence.py
- Raw output: _r295/round6/a/result.txt (165 lines)
- Summary: _r295/round6/a/SUMMARY_A.md

DONE
