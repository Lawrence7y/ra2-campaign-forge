# S323 R5B2 Card A - SUMMARY (verdict H1)

## Verdict

H1 is supported. The three outside-parent accesses at 0x66fe06, 0x66fe0c and 0x66fe26 lie in one ret-bounded body, share a single esi provenance chain, and the tail-field operand encodings match the strict parent body writes in syntax and displacement. The static common-base chain supports one object tail family. No runtime execution-order or object-identity claim is made beyond this static chain.

## Evidence counts

- Corpus physical lines: 1392706 (expected 1392706). Parse failures: 0.
- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (match).
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (match).
- Ret-bounded consumer body: 0x66d527 .. 0x671e8b, 5069 rows, exactly 2 ret rows (both boundaries).
- Nearest pre/post ret for each target is identical (0x66d527 / 0x671e8b).
- Direct call or jmp rows in body: 5069 window rows, internal direct targets 65, outside-body unique targets 66, indirect call/jmp rows 0.
- ESI register writes in body: 3 (0x66d542 push esi, 0x66d547 mov esi, ecx, 0x671e41 add esi, 0x1800; 0x671e86 pop esi is a stack restore, not a base-defining write in the relevant chain).
- Earliest esi from register: 0x66d547 8bf1 mov esi, ecx. No esi write between 0x66d547 and 0x66fe26.
- ESI uses before 0x66fe06 in body: all listed in result.txt S4, beginning 0x66fd10.
- Whole-corpus exact esi+0x13e8 / esi+0x13ec census: 5 rows (2 parent, 3 consumer).

## Body bounds and branch structure

- Consumer body: 0x66d527 (ret c20400) .. 0x671e8b (ret c20400).
- Parent body: 0x665647 (ret c20400) .. 0x667a26 (ret c20400).
- All rets and all direct call/jmp targets (inside and outside) are enumerated in result.txt S3.
- The 65 internal direct targets are short jmp rel8 rows; 66 unique outside-body direct call/jmp targets are listed with counts.

## PE anchors (image base 0x400000)

- 0x66fe06 off 0x26fe06 raw32 8b8eec1300008b96e8130000a19c0c7f0051526874c58300508bcfe8aa85ebff dword0 0x13ec8e8b
- 0x66fe0c off 0x26fe0c raw32 8b96e8130000a19c0c7f0051526874c58300508bcfe8aa85ebffdd9ee8130000 dword0 0x13e8968b
- 0x66fe26 off 0x26fe26 raw32 dd9ee81300008a8ef11700008b159c0c7f00516860c58300528bcfe8aa97ebff dword0 0x13e89edd
- 0x66714a off 0x26714a raw32 899ee81300008d8ef01300005389aeec130000e84e0ce1ffc786f0130000d84d dword0 0x13e89e89
- 0x667157 off 0x267157 raw32 89aeec130000e84e0ce1ffc786f0130000d84d7e00899e10140000899e141400 dword0 0x13ecae89

## Key operand comparison

- Parent: 0x66714a 899ee8130000 mov dword ptr [esi + 0x13e8], ebx
- Parent: 0x667157 89aeec130000 mov dword ptr [esi + 0x13ec], ebp
- Consumer: 0x66fe06 8b8eec130000 mov ecx, dword ptr [esi + 0x13ec]
- Consumer: 0x66fe0c 8b96e8130000 mov edx, dword ptr [esi + 0x13e8]
- Consumer: 0x66fe26 dd9ee8130000 fstp qword ptr [esi + 0x13e8]
- Displacement bytes e8130000 / ec130000 match exactly; modrm base bits (8e/96/9e/ae) are all esi-based with disp32.

## Controls

Positive: hashes match; row count matches 1392706; parse failures zero; each target unique; each parent write unique; fake addresses 0x66fe07/0x66fe0d/0x66fe27 absent; interval bounds identical across targets; both body and parent bounded by exactly 2 rets; consumer census rows = 3.

Negative: no esi write between establishment (0x66d547) and last target (0x66fe26); census total exactly 5; zero fake rows.

All output files are LF only with zero CR and zero backticks.

## Files

- evidence.py
- result.txt
- SUMMARY_A.md

## Turn accounting

Requested budget: 80 turns. Actual: 17 turns (1 baseline composite, 1 bounded scan, 1 persisted-output read, 1 grep/tail, 1 final bounded pass, 1 parent bounded pass, 1 evidence script write, 1 combined run/verify, 1 summary write, 1 integrity check, 4 script edits, 1 grep, 1 final rerun/verify). Turn count is self-reported from this session's visible tool calls.
