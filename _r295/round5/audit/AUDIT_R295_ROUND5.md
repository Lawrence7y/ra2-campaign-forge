# R295 round5 cross-family audit (card A / card B recompute)

Auditor: R17 subagent, role = audit, family = deepseek.
Mode: read-only. No gamemd.exe launch, no injection, no md.disasm, no writes to card deliverables, R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD, BOARD_ARCHIVE.
Evidence artifacts: audit.py (script, sha256 2898ea439bb78f1bbf428b81df9660abd6cd79092d6037fc7778650ff66225ce), audit.txt (full transcript, 240 lines, sha256 afb76f0bb350f34e71d8f658585fde6e655b6733906f01efd56b0dea237110a3).

## Scoreboard

| claim | verdict | one-line basis |
|---|---|---|
| A1 | PASS | PE sha256, corpus sha256, 1392706 lines, six deliverables present and LF-only |
| A2 | PASS | 41 insns, 0x7b4630..0x7b468b, ret 4 at 0x7b468b, 5 data writes enumerated, arg from [esp+0xc] |
| A3 | PASS | six E8 sites at 0x5d7d5a/86/b2/de/0a/36, stride 0x2c, helper call = caller - 0x0d |
| A4 | PASS | vtables match, vslot==edx for T2..T6 only (T1 N), ecx slot 0xc then 0x8 x5 |
| B1 | REFUTED | 0x5d7590, 0x5d7598, 0x5d759a correct; 0x5d75aa is mov [esp+0x68],esi, not ,ecx |
| B2 | PASS | both card texts end with DONE, both carry VERDICT H2, both summaries nonempty LF |
| B3 | PASS | zero ff1x indirect calls in the first 0x120 bytes; all three function-wide FF/2 calls sit beyond it |
| C1 | PASS | 0x12345670, 0x12345678, 0x7eeec0 and [esp+0x200] all yield zero in corpus, symbols.json and PE |

Claims: 8 total, 7 PASS, 1 REFUTED (B1). Self-tests: 13 total, 0 FAIL.

## Claim A1 - identity

- PE sha256 measured 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- Corpus sha256 measured 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
- Corpus lines measured 1392706.
- Six deliverables, all CR count 0, all ending with 0x0a:

| file | bytes | lines | sha256 |
|---|---|---|---|
| a/cardA.py | 15398 | 411 | 0901ab0f9715234254a8ad08ad4e549fd731670c9ac58c33e2c39936a1b2d444 |
| a/cardA.txt | 8586 | 227 | 8ea7c4c032a57a92093e58c8593a2b3d8de99498e2d9f2c0a09e53cba50585e1 |
| a/SUMMARY_A.md | 1860 | 44 | e3c4cd52912ab080a63b6cf1d4f89d1554109f1b0f88ba5b64b30bbecf8850ee |
| b/cardB.py | 14327 | 341 | d9a2643cfaddc5b32750c124cc7d8f3c505cc5ebd7e695e0d4608455ad201b46 |
| b/cardB.txt | 11946 | 225 | 5925ec4c4cbd1860a99e620ff28d6fc1625115eecb82be0d2a7e38b7ffc99db1 |
| b/SUMMARY_B.md | 1701 | 17 | 77bca9593fccfeb26c59796fd0df9364cc16e960a51251f8933da984b8fe8d1e |

## Claim A2 - helper 0x7b4630..0x7b468b

Measured 41 instructions, corpus lines 1326791..1326831. First row 0x7b4630 bytes 53 push ebx. Last row 0x7b468b bytes c20400 ret 4 (92 bytes total, 0x5c).

Data-writing instructions, 5:

- 0x7b463b c70300000000 mov dword ptr [ebx], 0
- 0x7b465e 8903 mov dword ptr [ebx], eax
- 0x7b4662 c60000 mov byte ptr [eax], 0
- 0x7b467d f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
- 0x7b4684 f3a4 rep movsb byte ptr es:[edi], dword ptr [esi]

Argument chain: call return address, then push ebx (0x7b4630) and push esi (0x7b4631) give three pushes, so 0x7b4632 8b74240c mov esi, dword ptr [esp + 0xc] reads the first stack argument. The later push edi at 0x7b463a shifts it to [esp+0x10], which the helper does not use.

PE crosscheck: concatenated corpus bytes for the window equal the PE .text bytes at 0x7b4630, length 0x5e, equal True.

## Claim A3 - six E8 sites

| corpus line | call VA | bytes | stride to next |
|---|---|---|---|
| 666034 | 0x005d7d5a | e831f8ffff | 0x2c |
| 666043 | 0x005d7d86 | e805f8ffff | 0x2c |
| 666052 | 0x005d7db2 | e8d9f7ffff | 0x2c |
| 666061 | 0x005d7dde | e8adf7ffff | 0x2c |
| 666070 | 0x005d7e0a | e881f7ffff | 0x2c |
| 666079 | 0x005d7e36 | e855f7ffff | 0x2c |

Caller minus helper-call VA: 0x5d7d5a-0x5d7d4d, 0x5d7d86-0x5d7d79, 0x5d7db2-0x5d7da5, 0x5d7dde-0x5d7dd1, 0x5d7e0a-0x5d7dfd, 0x5d7e36-0x5d7e29, every one 0x0d. No call to 0x5d7590 originates inside 0x5d7590.

## Claim A4 - slot alignment

Vtable immediate stores inside 0x5d7d3c..0x5d7e49:

| triple | store VA | slot | immediate | bytes |
|---|---|---|---|---|
| T1 | 0x005d7d45 | 0x10 | 0x007eeebc | c7442410bcee7e00 |
| T2 | 0x005d7d6c | 0x10 | 0x007eeeb0 | c7442410b0ee7e00 |
| T3 | 0x005d7d98 | 0x14 | 0x007eeea4 | c7442414a4ee7e00 |
| T4 | 0x005d7dc4 | 0x18 | 0x007eee98 | c744241898ee7e00 |
| T5 | 0x005d7df0 | 0x1c | 0x007eee8c | c744241c8cee7e00 |
| T6 | 0x005d7e1c | 0x20 | 0x007eee80 | c744242080ee7e00 |

Immediate ladder deltas are -0xc five times, consistent with 2-vfunc initializer vtables of 12 bytes each.

Recomputed triple table (caller, helper call, last lea ecx before helper, vtable slot, edx slot, vslot==edx, ecx slot):

| caller | helper | ecx lea | vslot | edx | equal | ecx slot |
|---|---|---|---|---|---|---|
| 0x005d7d5a | 0x005d7d4d | 0x005d7d41 ecx,[esp+0xc] | 0x10 | 0xc | NO | 0xc |
| 0x005d7d86 | 0x005d7d79 | 0x005d7d68 ecx,[esp+8] | 0x10 | 0x10 | YES | 0x8 |
| 0x005d7db2 | 0x005d7da5 | 0x005d7d94 ecx,[esp+8] | 0x14 | 0x14 | YES | 0x8 |
| 0x005d7dde | 0x005d7dd1 | 0x005d7dc0 ecx,[esp+8] | 0x18 | 0x18 | YES | 0x8 |
| 0x005d7e0a | 0x005d7dfd | 0x005d7dec ecx,[esp+8] | 0x1c | 0x1c | YES | 0x8 |
| 0x005d7e36 | 0x005d7e29 | 0x005d7e18 ecx,[esp+8] | 0x20 | 0x20 | YES | 0x8 |

The 0x8 inheritance is structural: each T2..T6 block begins 8d4c2408 lea ecx,[esp+8] four bytes after the preceding 0x7b46f0 cleanup call returns (0x5d7d63->0x5d7d68, 0x5d7d8f->0x5d7d94, 0x5d7dbb->0x5d7dc0, 0x5d7de7->0x5d7dec, 0x5d7e13->0x5d7e18). The cleanup body 0x7b46f0..0x7b4709 touches only [esi] and frees through 0x7c8b3d, so it does not disturb the vtable slot.

Corroboration from out/reverse/symbols.json: all six immediates resolve to MultipleplayerGameMode initializer classes, each with 2 vfuncs and base InitializerBase@MultiplayerGameMode. 0x7eee74, the vtable stored at 0x5d7cd0 just before this function, resolves to InitializerBase@MultiplayerGameMode itself - the base object whose derived mode objects the six triples construct.

## Claim B1 - REFUTED

| VA | bytes | instruction | claim |
|---|---|---|---|
| 0x5d7590 | 81ec14010000 | sub esp, 0x114 | correct |
| 0x5d7598 | 8bf1 | mov esi, ecx | correct |
| 0x5d759a | 8954246c | mov dword ptr [esp + 0x6c], edx | correct |
| 0x5d75aa | 89742468 | mov dword ptr [esp + 0x68], esi | claim says ecx |

ModRM byte of the failing instruction is 0x74: mod = 01, reg = 110 = esi, rm = 100 (SIB). The stored register is ESI. PE bytes at 0x5d7590..0x5d75af match the corpus exactly, so this is not a corpus transcription artifact.

Semantically the claim's intent survives: 0x5d7598 sets esi := ecx, so [esp+0x68] does hold ecx's value. The literal operand is nonetheless wrong, and no card asserts it - card A never mentions 0x5d75aa, card B B1 gate only checks entry bytes and the 0x6c save. The defect is in the claim text, not in either deliverable.

## Claim B2 - endings and verdicts

- cardA.txt last nonblank line: DONE; verdict token found: VERDICT H2.
- cardB.txt last nonblank line: DONE; verdict token found: VERDICT H2.
- SUMMARY_A.md 1860 bytes, CR 0; SUMMARY_B.md 1701 bytes, CR 0.

## Claim B3 - indirect calls in the first 0x120 bytes

Window 0x5d7590..0x5d76af holds 71 instructions. FF opcodes with ModRM reg field 2 or 3 (the FF /2 and FF /3 indirect call forms, i.e. FF10..FF1F for mod 00): zero. Calls with a memory operand: zero. The claim's "report zero if none" branch applies.

Whole-function FF /2 calls, all outside the window:

| VA | bytes | operand |
|---|---|---|
| 0x005d79d0 | ff5204 | dword ptr [edx + 4] |
| 0x005d7b16 | ff5008 | dword ptr [eax + 8] |
| 0x005d7bcc | ff5208 | dword ptr [edx + 8] |

Saved edx slot traffic inside the function is exactly one store and one load: store at 0x005d759a 8954246c mov dword ptr [esp + 0x6c], edx, load at 0x005d7655 8b74246c mov esi, dword ptr [esp + 0x6c]. The loaded value reaches call arguments as push esi (0x5d7662, 0x5d76a1) and never becomes a call target. Card B's three-way classification matches the operand text I recomputed.

Detector correction made during this audit: my first FF pass tested the low nibble of ModRM instead of the reg field and produced false zeros; the final script decodes (modrm >> 3) and 7. This is a self-audit fix, recorded here for reproducibility.

## Claim C1 - fabricated inputs

| input | corpus VA lines | corpus operand mentions | symbols.json | PE raw bytes |
|---|---|---|---|---|
| 0x12345670 | 0 | 0 | 0 | 0 (70 56 34 12) |
| 0x12345678 | 0 | 0 | 0 | 0 (78 56 34 12) |
| 0x7eeec0 | 0 | 0 | 0 | 0 (c0 ee 7e 00) |

[esp+0x200]: 20 rows exist corpus-wide but zero are vtable stores inside the six-body window 0x5d7d3c..0x5d7e49.

Positive controls proving the detectors are live, not blind: symbols.json casefold lookup finds 007f7bdc and 007bc640 once each, and finds all six real vtables once each. Raw absence of 0x5d7590 and 0x7b4630 in symbols.json is expected - those functions are not virtual and are not symbolised, so it is not a defect of either card.

One nuance: 0x7eeec0 is a real .rdata address holding dword 0x5d8170, and 0x7eeebc holds 0x5d7ff0. Both are adjacent initializer data, but 0x7eeec0 carries no symbols.json vtable label and is never stored by the six bodies, so the claim's three zero counts stand.

## FLAGS on the deliverables (defects, not claim refutations)

- F1 cardA.txt A2 block: HELPER_WRITE_INSN_COUNT 3 lists only the three mov stores. Ground truth is 5 data-writing instructions; rep movsd 0x7b467d and rep movsb 0x7b4684 are omitted from the count and the write list. The card's own prose does mention the copy, so this is a count/label defect. The claim as written enumerates all five and is satisfied by the PE.
- F2 cardA.txt TRIPLE_TABLE and SUMMARY_A.md: ecx_arg 7b4630 prints NONE for T2..T6. Ground truth is 0x8, established by lea ecx,[esp+8] at 0x5d7d68 / 0x5d7d94 / 0x5d7dc0 / 0x5d7dec / 0x5d7e18. Card A scanned only forward of the vtable store, so it missed the lea that precedes it.
- F3 cardA.txt A4 block: the MATCH column is a three-way test over ecx_arg, vslot and edx, and prints MATCH_COUNT 0/6. That hides the true two-way result - vslot equals edx for T2..T6. It also contradicts card A's own A5 SLOT_REFS, which lists 0x005d7d7e lea edx,[esp+0x10] but shows only esp+0xc / esp+0x10 as referenced slots and therefore cannot represent the 0x14..0x20 slots at all.
- F4 cardA.txt POSITIVE_ASSERTIONS P2: states the vtable-store slot equals the edx slot for all six triples. False for T1 (vslot 0x10, edx 0xc) and in direct conflict with the card's own A4 MATCH=NO line for 0x005d7d5a. Card A's VERDICT H2 is still the correct conclusion - the disagreement between the helper output slot (0xc) and the vtable slot (0x10) is exactly what falsifies H1 - but P2 must be struck.
- F5 claim text (lead side): the B1 claim names mov [esp+0x68],ecx at 0x5d75aa. The instruction is mov dword ptr [esp+0x68],esi. Both cards are clean; only the claim wording is wrong, and it should be corrected so downstream cards do not copy it.
- F6 cardA.txt A3 windows: labeled WINDOW_END and 12 rows each, but the windows overlap (0x5d7d52, 0x5d7d56, 0x5d7d5a appear in both window 1 and window 2). Not an error, but per-window counts must not be summed to a body length. The non-overlapping body is 0x5d7d3c..0x5d7e49.

## Minimal reproducible commands

Host note: /usr/bin/awk is mawk and has no strtonum, and grep -P is unavailable, so the commands below use grep -E and python3 one-liners. All were run as written.

Identity and deliverables, one command:

    sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv; wc -l _r281_lead/insn.tsv; file _r295/round5/a/* _r295/round5/b/*

Helper window row count and its write list:

    python3 -c "lo,hi=0x7b4630,0x7b468b;print(sum(1 for l in open('_r281_lead/insn.tsv','rb') if lo<=int(l.split(chr(9).encode())[0],16)<=hi))"
    grep -cE '^7b46(3b|5e|62|7d|84)' _r281_lead/insn.tsv
    grep -E '^7b46(3b|5e|62|7d|84)' _r281_lead/insn.tsv

The five addresses are the complete write set; a broader filter on es: also matches the two repne scasb reads at 0x7b464a and 0x7b466e, which are why the address list is used instead of a pattern.

Six call sites and stride:

    grep -nE '	call	0x5d7590$' _r281_lead/insn.tsv

Entry bytes at 0x5d7590:

    grep -nE '^5d75(90|98|9a|aa)	' _r281_lead/insn.tsv

Vtable stores in the six-body window:

    python3 -c "import re;lo,hi=0x5d7d3c,0x5d7e49;[print(l.split(chr(9).encode())[0].decode()) for l in open('_r281_lead/insn.tsv','rb') if lo<=int(l.split(chr(9).encode())[0],16)<=hi and re.search(rb'0x7eee[0-9a-f]{2}',l)]"

Fabricated inputs, corpus and symbols:

    grep -c -i '12345670\|12345678\|7eeec0' _r281_lead/insn.tsv out/reverse/symbols.json

Full audit rerun:

    timeout 900 python3 _r295/round5/audit/audit.py > _r295/round5/audit/audit.txt 2>&1; tail -20 _r295/round5/audit/audit.txt

## Self-tests (13, all PASS in the final run)

POS: helper entry row 53 at line 1326791; helper count 41 with ret 4 last; entry row 81ec14010000; six vtable immediates; six call sites; PE bytes equal corpus bytes for both windows (0x5e and 0x20); VA rows unique and monotonic (473 rows); T2..T6 ecx re-established at [esp+8] after each 0x7b46f0 cleanup.

NEG: fabricated VAs 0x12345670 and 0x12345678 zero lines; fabricated [esp+0x200] zero vtable stores; fabricated vtable 0x7eeec0 zero store bytes; no self-call to 0x5d7590; detector-not-blind control (6 vtable hits, 1 slot store).

## Rerun stability

audit.py sha256 2898ea439bb78f1bbf428b81df9660abd6cd79092d6037fc7778650ff66225ce, deterministic output, single pass over the 1392706-line corpus, no network, no PE execution, no md.disasm.

DONE
