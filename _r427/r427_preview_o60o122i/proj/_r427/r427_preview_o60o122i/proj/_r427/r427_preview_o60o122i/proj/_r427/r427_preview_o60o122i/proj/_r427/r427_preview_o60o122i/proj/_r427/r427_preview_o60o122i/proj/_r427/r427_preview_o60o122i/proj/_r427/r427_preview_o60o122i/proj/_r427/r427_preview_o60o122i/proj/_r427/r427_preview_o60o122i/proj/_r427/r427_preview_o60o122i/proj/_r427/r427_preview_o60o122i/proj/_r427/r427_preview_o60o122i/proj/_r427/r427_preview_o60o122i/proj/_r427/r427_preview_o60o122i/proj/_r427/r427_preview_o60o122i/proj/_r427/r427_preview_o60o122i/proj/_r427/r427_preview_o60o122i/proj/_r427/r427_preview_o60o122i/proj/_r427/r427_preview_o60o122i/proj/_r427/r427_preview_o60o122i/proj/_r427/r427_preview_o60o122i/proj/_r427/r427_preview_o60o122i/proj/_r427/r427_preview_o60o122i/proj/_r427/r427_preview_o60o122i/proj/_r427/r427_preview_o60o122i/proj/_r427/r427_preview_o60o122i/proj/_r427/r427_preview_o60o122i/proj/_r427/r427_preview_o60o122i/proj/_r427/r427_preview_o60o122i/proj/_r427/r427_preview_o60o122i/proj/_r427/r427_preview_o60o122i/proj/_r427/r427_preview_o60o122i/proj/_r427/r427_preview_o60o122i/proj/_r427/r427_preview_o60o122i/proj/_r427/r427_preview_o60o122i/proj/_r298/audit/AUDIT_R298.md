# R298 cross-family audit — R298A / R298B static claim verification

Read-only audit. Every number below was recomputed from the PE image and the
instruction corpus; no card text was taken as authority.

- Auditor family: deepseek (cross-family vs the R298 authors)
- Mode: static-only. gamemd.exe was never launched; no injection, no dynamic sampling.
- Corpus: _r281_lead/insn.tsv, 1392706 rows
- PE: ra2bench/gamemd.exe, 4825360 bytes

## Input hashes

| input | sha256 |
|---|---|
| ra2bench/gamemd.exe | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| _r281_lead/insn.tsv | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |

## Section table (parsed from PE headers)

| section | VA start | VA end | raw ptr | raw size |
|---|---|---|---|---|
| .text | 0x401000 | 0x7e038d | 0x1000 | 0x3e0000 |
| .rdata | 0x7e1000 | 0x811074 | 0x3e1000 | 0x31000 |
| .data | 0x812000 | 0xb79be4 | 0x412000 | 0x6c000 |
| .rsrc | 0xb7a000 | 0xb92128 | 0x47e000 | 0x19000 |
| .detour | 0xb93000 | 0xb95718 | 0x497000 | 0x3000 |

## Verdicts

| claim | verdict | measured evidence |
|---|---|---|
| A1 | PASS | raw 0x005c5990 hits=1 at .rdata VA 0x7ee350; .text=0 .data=0 |
| A2 | PASS | 24 dwords at file 0x3ee3b0; equal_0x5c5990=0 range_hits=0 slot0=0x5c5940 |
| A3 | PASS | 4 immediate writes at 0x5c16e9 0x5c5946 0x5c5996 0x5c5a98, all bytes c706b0e37e00 ([esi] disp0) |
| A4 | PASS | corpus call/jmp edges to 0x5c5990=0; raw E8/E9 edges=0; text lines with literal 5c5990=1 (corpus line 636816, the 0x5c5990 instruction) |
| B1 | PASS | mov eax,[esp+4]@0x5d86d0; mov [esi+8],eax@0x5d86e0; shl eax,2@0x5d8700; call 0x7c8e17@0x5d8704; mov [esi+4],eax@0x5d870c. GATE: shl path requires arg1!=0 AND arg2==0 (je 0x5d8713 / je 0x5d8700) |
| B2 | PASS | ecx=0xabfda0@0x5d7d03; push0@0x5d7cf7; push0@0x5d7cfb; call 0x5d86d0@0x5d7d08; push 0x5d5b20@0x5d7d0d; call 0x7c978a@0x5d7d12; add esp,4@0x5d7d17 |
| B3 | REFUTED | family present in both windows (PASS part), but order claim fails: proven=0xabfda4 -> 0xabfda0 -> 0xabfdb4 -> 0xabfdb0; 0x5d5f30 direct=0xabfda0 -> 0xabfdb4 -> 0xabfdb0 -> 0xabfda4 / interprocedural=0xabfda4 -> 0xabfda0 -> 0xabfdb4 -> 0xabfdb0; 0x5d6130 has no direct 0xabfda4 write and its interprocedural order=0xabfda4 -> 0xabfda0 -> 0xabfdb4 -> 0xabfdb0 equals proven |
| B4 | PASS | 0x5d8713 [esi]=0x7eed20; 0x5d8719 [esi+0x14]=0xa; 0x5d8720 [esi+0x10]=0 |

Print the full evidence with: python3 _r298/audit/audit.py, or read _r298/audit/audit.txt.

## Per-claim evidence

### A1 — raw dword 0x005c5990 uniqueness  [PASS]

- Unaligned search of the whole PE for bytes 90595c00 returns exactly 1 hit.
- Hit file offset 0x3ee350, section .rdata, VA 0x7ee350, 4-byte aligned.
- .text hits 0, .data hits 0.

### A2 — vtable image at 0x7ee3b0  [PASS]

- 24 dwords / 96 bytes at file offset 0x3ee3b0, section .rdata.
- dwords equal to 0x5c5990: 0.
- dwords inside 0x5c5990..0x5c59d6 inclusive: 0.
- slot 0 = 0x5c5940 (expected 0x5c5940).
- 0x7ee350 (the A1 hit) sits at +0xa0 from 0x7ee3b0, outside the 96-byte image.

### A3 — four immediate writes of 0x7ee3b0  [PASS]

| VA | bytes | encoding |
|---|---|---|
| 0x5c16e9 | c706b0e37e00 | mov dword ptr [esi], 0x7ee3b0 |
| 0x5c5946 | c706b0e37e00 | mov dword ptr [esi], 0x7ee3b0 |
| 0x5c5996 | c706b0e37e00 | mov dword ptr [esi], 0x7ee3b0 |
| 0x5c5a98 | c706b0e37e00 | mov dword ptr [esi], 0x7ee3b0 |

- All four are c706b0e37e00 = mov dword ptr [esi], 0x7ee3b0; ModRM 0x06 -> [esi] with zero displacement.
- Byte pattern b0e37e00 corpus hits 4; no additional absolute-store encoding (c705...b0e37e00) exists.

### A4 — no E8/E9 edge to 0x5c5990  [PASS]

- Corpus call/jmp with target 0x5c5990: 0.
- Raw .text E8/E9 rel32 resolving to 0x5c5990: 0.
- Corpus text lines containing literal 5c5990: 1 — corpus line 636816, VA 0x5c5990, bytes 56 (push esi).
- push imm32 0x5c5990: corpus 0, raw 0.

### B1 — callee 0x5d86d0 argument dataflow  [PASS]

| VA | bytes | instruction |
|---|---|---|
| 0x5d86d0 | 8b442404 | mov eax, dword ptr [esp + 4] |
| 0x5d86d4 | 56 | push esi |
| 0x5d86d5 | 8bf1 | mov esi, ecx |
| 0x5d86d7 | 85c0 | test eax, eax |
| 0x5d86d9 | c7460400000000 | mov dword ptr [esi + 4], 0 |
| 0x5d86e0 | 894608 | mov dword ptr [esi + 8], eax |
| 0x5d86e3 | c6460c01 | mov byte ptr [esi + 0xc], 1 |
| 0x5d86e7 | c6460d00 | mov byte ptr [esi + 0xd], 0 |
| 0x5d86eb | c70640ed7e00 | mov dword ptr [esi], 0x7eed40 |
| 0x5d86f1 | 7420 | je 0x5d8713 |
| 0x5d86f3 | 8b4c240c | mov ecx, dword ptr [esp + 0xc] |
| 0x5d86f7 | 85c9 | test ecx, ecx |
| 0x5d86f9 | 7405 | je 0x5d8700 |
| 0x5d86fb | 894e04 | mov dword ptr [esi + 4], ecx |
| 0x5d86fe | eb13 | jmp 0x5d8713 |
| 0x5d8700 | c1e002 | shl eax, 2 |
| 0x5d8703 | 50 | push eax |
| 0x5d8704 | e80e071f00 | call 0x7c8e17 |
| 0x5d8709 | 83c404 | add esp, 4 |
| 0x5d870c | 894604 | mov dword ptr [esi + 4], eax |
| 0x5d870f | c6460d01 | mov byte ptr [esi + 0xd], 1 |
| 0x5d8713 | c70620ed7e00 | mov dword ptr [esi], 0x7eed20 |
| 0x5d8719 | c746140a000000 | mov dword ptr [esi + 0x14], 0xa |
| 0x5d8720 | c7461000000000 | mov dword ptr [esi + 0x10], 0 |
| 0x5d8727 | 8bc6 | mov eax, esi |
| 0x5d8729 | 5e | pop esi |
| 0x5d872a | c20800 | ret 8 |

Structural facts all verified; the phrase when zero in the claim is imprecise.
Measured gating: the shl/call allocation path is skipped when arg1 == 0
(je 0x5d8713 at 0x5d86f1) and is entered when arg1 != 0 and arg2 == 0
(je 0x5d8700 at 0x5d86f9, where [esp+0xc] is arg2 because push esi at
0x5d86d4 shifted the frame by 4).

### B2 — caller 0x5d7ce0 argument setup  [PASS]

| VA | bytes | instruction |
|---|---|---|
| 0x5d7ce0 | 83ec1c | sub esp, 0x1c |
| 0x5d7ce3 | 53 | push ebx |
| 0x5d7ce4 | 56 | push esi |
| 0x5d7ce5 | 33f6 | xor esi, esi |
| 0x5d7ce7 | bb01000000 | mov ebx, 1 |
| 0x5d7cec | a070fdab00 | mov al, byte ptr [0xabfd70] |
| 0x5d7cf1 | 84c3 | test bl, al |
| 0x5d7cf3 | 7525 | jne 0x5d7d1a |
| 0x5d7cf5 | 8ac8 | mov cl, al |
| 0x5d7cf7 | 6a00 | push 0 |
| 0x5d7cf9 | 0acb | or cl, bl |
| 0x5d7cfb | 6a00 | push 0 |
| 0x5d7cfd | 880d70fdab00 | mov byte ptr [0xabfd70], cl |
| 0x5d7d03 | b9a0fdab00 | mov ecx, 0xabfda0 |
| 0x5d7d08 | e8c3090000 | call 0x5d86d0 |
| 0x5d7d0d | 68205b5d00 | push 0x5d5b20 |
| 0x5d7d12 | e8731a1f00 | call 0x7c978a |
| 0x5d7d17 | 83c404 | add esp, 4 |
| 0x5d7d1a | 3b35b0fdab00 | cmp esi, dword ptr [0xabfdb0] |
| 0x5d7d20 | 7d1a | jge 0x5d7d3c |
| 0x5d7d22 | e899ddffff | call 0x5d5ac0 |
| 0x5d7d27 | 8b4004 | mov eax, dword ptr [eax + 4] |
| 0x5d7d2a | 8b0cb0 | mov ecx, dword ptr [eax + esi*4] |
| 0x5d7d2d | 8d04b0 | lea eax, [eax + esi*4] |
| 0x5d7d30 | 85c9 | test ecx, ecx |
| 0x5d7d32 | 7405 | je 0x5d7d39 |
| 0x5d7d34 | 8b11 | mov edx, dword ptr [ecx] |
| 0x5d7d36 | 53 | push ebx |
| 0x5d7d37 | ff12 | call dword ptr [edx] |
| 0x5d7d39 | 46 | inc esi |
| 0x5d7d3a | ebb0 | jmp 0x5d7cec |
| 0x5d7d3c | 68000c8300 | push 0x830c00 |

- ecx = 0xabfda0 at 0x5d7d03; arg1 = push 0 at 0x5d7cf7; arg2 = push 0 at 0x5d7cfb.
- call 0x5d86d0 at 0x5d7d08; callee epilogue 0x5d872a is c20800 (ret 8), so the
  callee consumes exactly those two pushed dwords.
- push 0x5d5b20 at 0x5d7d0d is the single stack argument of call 0x7c978a at
  0x5d7d12, released by add esp,4 at 0x5d7d17. It is not an argument of 0x5d86d0.

### B3 — four-global family and write order  [REFUTED]

The family-membership half of the claim is verified: both windows reference all
four globals. The order half fails.

Proven reference order (identical for all three entries, direct writes):

- 0xabfda4 -> 0xabfda0 -> 0xabfdb4 -> 0xabfdb0

| entry | family globals | direct-write order | order incl. callee write |
|---|---|---|---|
| 0x5d5f30 | 4/4 | 0xabfda0 -> 0xabfdb4 -> 0xabfdb0 -> 0xabfda4 (4/4) | 0xabfda4 -> 0xabfda0 -> 0xabfdb4 -> 0xabfdb0 (4/4) |
| 0x5d6130 | 4/4 | 0xabfda0 -> 0xabfdb4 -> 0xabfdb0 (3/4) | 0xabfda4 -> 0xabfda0 -> 0xabfdb4 -> 0xabfdb0 (4/4) |

Decisive measured fact. 0x5d89f0 opens with mov esi, ecx (0x5d89f5) and then
executes mov dword ptr [esi+4], edx with edx = 0 (0x5d89fb). Because ecx is the
container head 0xabfda0, every call to 0x5d89f0 zeroes 0xabfda4 inside the
callee, before control returns to the caller. Counting that write at the call
site, both candidate windows produce
0xabfda4 -> 0xabfda0 -> 0xabfdb4 -> 0xabfdb0 — byte-identical to the proven
order from 0x5d5ac0 / 0x5d5e10 / 0x5d5ed0.

- 0x5d6130 has no direct store to 0xabfda4 anywhere in its window (0x5d61fb is a
  read). Its direct-only sequence covers only 3 of 4 globals, so it cannot even be
  compared as a complete order. With the callee write counted, order = proven.
  R298A/R298B cardB PART2 prints exactly that order and therefore agrees with this
  refutation; cardB CONCLUSIONS item 1 contradicts its own PART2 line.
- 0x5d5f30 does delay its direct 0xabfda4 store to 0x5d5fa1, giving direct-only
  order 0xabfda0 -> 0xabfdb4 -> 0xabfdb0 -> 0xabfda4. But the 0x5d5f62 call to
  0x5d89f0 already wrote 0xabfda4 first, so the claim is an artefact of dropping
  the callee write. Convention-dependent, not a measured difference.

Verdict: REFUTED as stated. Four-global family membership PASSES for both
windows; the order difference does not exist under complete accounting.

### B4 — terminal field writes  [PASS]

| VA | bytes | instruction |
|---|---|---|
| 0x5d8713 | c70620ed7e00 | dword ptr [esi], 0x7eed20 |
| 0x5d8719 | c746140a000000 | dword ptr [esi + 0x14], 0xa |
| 0x5d8720 | c7461000000000 | dword ptr [esi + 0x10], 0 |

Order by address: [esi] (0x5d8713) -> [esi+0x14] (0x5d8719) -> [esi+0x10] (0x5d8720),
exactly the sequence listed in the claim.

## Self-tests

| test | result | detail |
|---|---|---|
| T01 corpus strictly ascending, no dup | PASS | rows=1392706 ascending=True |
| T02 every corpus row matches PE bytes | PASS | mismatches=0 samples=[] |
| T03 positive control 0x5c5996 bytes | PASS | pe=c706b0e37e00 |
| T04 positive control 0x5d8700 shl eax,2 | PASS | pe=c1e002 |
| T05 detector positive control finds 0x7ee350 | PASS | raw hits=['0x3ee350'] |
| T06 negative control 0x7ee3c0 window has no 0x005c5990 | PASS | window=0x7ee3c0..0x7ee420 bytes=96 literal_hits=0 |
| T07 negative control 0x7ee3b0 dump excludes 0x5c5990 | PASS | vt_dword_count=24 equal_hits=0 |
| T08 range test 0x5c5990..0x5c59d6 inclusive bounds | PASS | lo=0x5c5990 hi=0x5c59d6 |
| T09 four-global detector positive control 0x5d5ac0 | PASS | writes=4 globals=['0xabfda4', '0xabfda0', '0xabfdb4', '0xabfdb0'] |
| T10 callee 0x5d86d0 window PE byte match | PASS | instructions=27 |
| T11 caller 0x5d7ce0 window PE byte match | PASS | instructions=32 |
| T13 lifecycle windows end at their single first ret | PASS | 0x5d5ac0 first_ret=0x5d5b17 exp=0x5d5b17 rets=1; 0x5d5e10 first_ret=0x5d5e72 exp=0x5d5e72 rets=1; 0x5d5ed0 first_ret=0x5d5f27 exp=0x5d5f27 rets=1; 0x5d5f30 first_ret=0x5d5ff8 exp=0x5d5ff8 rets=1; 0x5d6130 first_ret=0x5d62bb exp=0x5d62bb rets=1 |
| T12 callee epilogue ret 8 consumes two pushes | PASS | epilogue=0x5d872a bytes=c20800 |

Self-test total: 13/13 PASS.

## Minimal recompute commands

Run from /home/t628/projects/ra2-campaign-forge. Each line is a complete,
self-contained verification of one claim.

- Full audit: python3 _r298/audit/audit.py
- A1: python3 -c "d=open('ra2bench/gamemd.exe','rb').read();p=bytes.fromhex('90595c00');i=-1\nwhile True:\n i=d.find(p,i+1)\n if i<0:break\n print(hex(i))"
- A2: python3 -c "import struct;d=open('ra2bench/gamemd.exe','rb').read();v=[struct.unpack_from('<I',d,0x3ee3b0+4*i)[0] for i in range(24)];print([hex(x) for x in v])"
- A3: rg -n '7ee3b0' _r281_lead/insn.tsv
- A4: rg -n '5c5990' _r281_lead/insn.tsv
- B1/B4: rg -n '^5d86[0-9a-f]{2}\t' _r281_lead/insn.tsv
- B2: rg -n '^5d7c[e-f][0-9a-f]\t|^5d7d[0-3][0-9a-f]\t' _r281_lead/insn.tsv
- B3: rg -n 'abfda0|abfda4|abfdb0|abfdb4' _r281_lead/insn.tsv
- hashes: sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv

## Method and safety

- Single streaming pass over the corpus; only 11 small VA windows retained in
  memory. No whole-text disassembly, no capstone md.detail=True anywhere.
- Every corpus row's bytes were reconciled against the PE image; mismatch
  count is in self-test T02.
- No files written outside _r298/audit/. No invariant file touched. No process
  launched; no orphan process created.

DONE
