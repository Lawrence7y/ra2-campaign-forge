# R325 Card A Summary - static caller provenance

## Verdict

H2. A decoded caller-body write uses a register established from the record-base globals and is bounded to that base inside the caller window.

H2 is limited to record-base writes. There are zero exact destination writes to the count global 0x87cba4 inside any caller window; the three count reads remain reads only. No runtime value or execution order is inferred.

## Corpus and controls

Corpus sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
Expected sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
Hash match: YES
Row count: 1392706 (expected 1392706, match YES)
Decoded ret rows: 31057
Positive controls: 0x7d48de, 0x7d4b96, 0x7d5a32 each present once as exact reader rows in their expected owner windows.
Negative controls: 0x87cb99=0, 0x87cb9d=0, 0x87cba1=0, 0x87cba3=0, 0x87cba5=0
Fake-row guard: PASS. All 90 reported row addresses were checked against the stream; no synthetic row is reported.

## Owner rule and exact windows

Owner start is the row after the nearest preceding decoded ret; owner end is the nearest following decoded ret in address order. This is a decoded-address window, not a compiler function boundary claim.

Preserved R324 owner windows:

- R324 owner 30647: 0x7d482c .. 0x7d4974
- R324 owner 30649: 0x7d4a10 .. 0x7d4b91
- R324 owner 30650: 0x7d4b92 .. 0x7d4bce
- R324 owner 30674: 0x7d58f0 .. 0x7d5a2d
- R324 owner 30675: 0x7d5a2e .. 0x7d5a67

Strict reader owners used by this card:

- OWNER_RD1: 0x7d482c .. 0x7d4974; reader 0x7d48de 8b0da4cb8700 mov ecx, dword ptr [0x87cba4]
- OWNER_RD2: 0x7d4b92 .. 0x7d4bce; reader 0x7d4b96 8b0da4cb8700 mov ecx, dword ptr [0x87cba4]
- OWNER_RD3: 0x7d5a2e .. 0x7d5a67; reader 0x7d5a32 8b0da4cb8700 mov ecx, dword ptr [0x87cba4]

## Direct caller rows

Caller rule: direct call whose immediate target equals a strict owner window start. Caller count: 3.

- call 0x7d48bd bytes=e8d0020000 mnem=call operands=0x7d4b92 owner=OWNER_RD2
  window prev ret 0x7d482b, next ret 0x7d4974, 105 rows; exact counts 0x87cb98=0 0x87cb9c=0 0x87cba0=2 0x87cba4=1
  exact-global writes 0; memory writes 4; established regs 1; bounded follow-ups 0
- call 0x7d4a7b bytes=e812010000 mnem=call operands=0x7d4b92 owner=OWNER_RD2
  window prev ret 0x7d4a0d, next ret 0x7d4b91, 138 rows; exact counts 0x87cb98=2 0x87cb9c=2 0x87cba0=0 0x87cba4=0
  exact-global writes 0; memory writes 10; established regs 4; bounded follow-ups 2
- call 0x7d5903 bytes=e826010000 mnem=call operands=0x7d5a2e owner=OWNER_RD3
  window prev ret 0x7d58ef, next ret 0x7d5a2d, 102 rows; exact counts 0x87cb98=2 0x87cb9c=2 0x87cba0=0 0x87cba4=0
  exact-global writes 0; memory writes 15; established regs 4; bounded follow-ups 1

## Caller-body instruction rows

### Caller 0x7d48bd -> OWNER_RD2

Exact references to 0x87cb98 (0):


Exact references to 0x87cb9c (0):


Exact references to 0x87cba0 (2):

- 0x7d4892 ff35a0cb8700 push dword ptr [0x87cba0]
- 0x7d48a9 ff35a0cb8700 push dword ptr [0x87cba0]

Exact references to 0x87cba4 (1):

- 0x7d48de 8b0da4cb8700 mov ecx, dword ptr [0x87cba4]

Exact-global destination writes (0):


Memory destination writes (4):

- [esi + 0x50]: 0x7d48a0 894650 mov dword ptr [esi + 0x50], eax
- [eax + 8]: 0x7d48db 894808 mov dword ptr [eax + 8], ecx
- [eax]: 0x7d495a 8930 mov dword ptr [eax], esi
- [eax]: 0x7d4967 c70016000000 mov dword ptr [eax], 0x16

Established registers from record globals (1):

- ecx: 0x7d48de 8b0da4cb8700 mov ecx, dword ptr [0x87cba4]

Follow-up uses of established registers (3 total, 0 bounded):

- ecx from 0x7d48de used at 0x7d48ea 8d0c49 lea ecx, [ecx + ecx*2] bounded=NO
- ecx from 0x7d48de used at 0x7d48ed 8d0c8a lea ecx, [edx + ecx*4] bounded=NO
- ecx from 0x7d48de used at 0x7d48f0 3bc1 cmp eax, ecx bounded=NO

### Caller 0x7d4a7b -> OWNER_RD2

Exact references to 0x87cb98 (2):

- 0x7d4b0f 8b0d98cb8700 mov ecx, dword ptr [0x87cb98]
- 0x7d4b31 8b1598cb8700 mov edx, dword ptr [0x87cb98]

Exact references to 0x87cb9c (2):

- 0x7d4b15 a19ccb8700 mov eax, dword ptr [0x87cb9c]
- 0x7d4b37 8b3d9ccb8700 mov edi, dword ptr [0x87cb9c]

Exact references to 0x87cba0 (0):


Exact references to 0x87cba4 (0):


Exact-global destination writes (0):


Memory destination writes (10):

- [ebp - 4]: 0x7d4a19 8365fc00 and dword ptr [ebp - 4], 0
- [ebp - 4]: 0x7d4a98 c745fc01000000 mov dword ptr [ebp - 4], 1
- [ebp - 8]: 0x7d4af5 8955f8 mov dword ptr [ebp - 8], edx
- [esi + 0x54]: 0x7d4af8 894e54 mov dword ptr [esi + 0x54], ecx
- [esi + 0x58]: 0x7d4b00 c746588c000000 mov dword ptr [esi + 0x58], 0x8c
- [ebp - 0xc]: 0x7d4b07 8955f4 mov dword ptr [ebp - 0xc], edx
- [edx + eax - 4]: 0x7d4b2c 836402fc00 and dword ptr [edx + eax - 4], 0
- [edi]: 0x7d4b46 890f mov dword ptr [edi], ecx
- [esi + 0x54]: 0x7d4b80 894654 mov dword ptr [esi + 0x54], eax
- [esi + 0x58]: 0x7d4b88 894658 mov dword ptr [esi + 0x58], eax

Established registers from record globals (4):

- ecx: 0x7d4b0f 8b0d98cb8700 mov ecx, dword ptr [0x87cb98]
- eax: 0x7d4b15 a19ccb8700 mov eax, dword ptr [0x87cb9c]
- edx: 0x7d4b31 8b1598cb8700 mov edx, dword ptr [0x87cb98]
- edi: 0x7d4b37 8b3d9ccb8700 mov edi, dword ptr [0x87cb9c]

Follow-up uses of established registers (16 total, 2 bounded):

- ecx from 0x7d4b0f used at 0x7d4b1a 03c1 add eax, ecx bounded=NO
- ecx from 0x7d4b0f used at 0x7d4b1c 3bc8 cmp ecx, eax bounded=NO
- ecx from 0x7d4b0f used at 0x7d4b20 8d0449 lea eax, [ecx + ecx*2] bounded=NO
- ecx from 0x7d4b0f used at 0x7d4b3d 41 inc ecx bounded=NO
- ecx from 0x7d4b0f used at 0x7d4b40 3bcf cmp ecx, edi bounded=NO
- ecx from 0x7d4b0f used at 0x7d4b46 890f mov dword ptr [edi], ecx bounded=NO
- eax from 0x7d4b15 used at 0x7d4b1a 03c1 add eax, ecx bounded=NO
- eax from 0x7d4b15 used at 0x7d4b1c 3bc8 cmp ecx, eax bounded=NO
- eax from 0x7d4b15 used at 0x7d4b20 8d0449 lea eax, [ecx + ecx*2] bounded=NO
- eax from 0x7d4b15 used at 0x7d4b23 c1e002 shl eax, 2 bounded=NO
- eax from 0x7d4b15 used at 0x7d4b29 83c00c add eax, 0xc bounded=NO
- eax from 0x7d4b15 used at 0x7d4b2c 836402fc00 and dword ptr [edx + eax - 4], 0 bounded=YES
- edx from 0x7d4b31 used at 0x7d4b3e 03fa add edi, edx bounded=NO
- edi from 0x7d4b37 used at 0x7d4b3e 03fa add edi, edx bounded=NO
- edi from 0x7d4b37 used at 0x7d4b40 3bcf cmp ecx, edi bounded=NO
- edi from 0x7d4b37 used at 0x7d4b46 890f mov dword ptr [edi], ecx bounded=YES

### Caller 0x7d5903 -> OWNER_RD3

Exact references to 0x87cb98 (2):

- 0x7d5952 8b1598cb8700 mov edx, dword ptr [0x87cb98]
- 0x7d5976 8b3d98cb8700 mov edi, dword ptr [0x87cb98]

Exact references to 0x87cb9c (2):

- 0x7d5958 8b0d9ccb8700 mov ecx, dword ptr [0x87cb9c]
- 0x7d597c 8b1d9ccb8700 mov ebx, dword ptr [0x87cb9c]

Exact references to 0x87cba0 (0):


Exact references to 0x87cba4 (0):


Exact-global destination writes (0):


Memory destination writes (15):

- [ebp + 8]: 0x7d5917 895d08 mov dword ptr [ebp + 8], ebx
- [eax + 8]: 0x7d5925 83600800 and dword ptr [eax + 8], 0
- [ebp - 4]: 0x7d593d 894dfc mov dword ptr [ebp - 4], ecx
- [esi + 0x54]: 0x7d5943 894e54 mov dword ptr [esi + 0x54], ecx
- [ecx + edi - 4]: 0x7d5971 836439fc00 and dword ptr [ecx + edi - 4], 0
- [esi + 0x58]: 0x7d5998 c7465883000000 mov dword ptr [esi + 0x58], 0x83
- [esi + 0x58]: 0x7d59a8 c7465881000000 mov dword ptr [esi + 0x58], 0x81
- [esi + 0x58]: 0x7d59b8 c7465884000000 mov dword ptr [esi + 0x58], 0x84
- [esi + 0x58]: 0x7d59c8 c7465885000000 mov dword ptr [esi + 0x58], 0x85
- [esi + 0x58]: 0x7d59d8 c7465882000000 mov dword ptr [esi + 0x58], 0x82
- [esi + 0x58]: 0x7d59e8 c7465886000000 mov dword ptr [esi + 0x58], 0x86
- [esi + 0x58]: 0x7d59f8 c746588a000000 mov dword ptr [esi + 0x58], 0x8a
- [esi + 0x58]: 0x7d5a07 897e58 mov dword ptr [esi + 0x58], edi
- [eax + 8]: 0x7d5a0e 83600800 and dword ptr [eax + 8], 0
- [esi + 0x54]: 0x7d5a19 894654 mov dword ptr [esi + 0x54], eax

Established registers from record globals (4):

- edx: 0x7d5952 8b1598cb8700 mov edx, dword ptr [0x87cb98]
- ecx: 0x7d5958 8b0d9ccb8700 mov ecx, dword ptr [0x87cb9c]
- edi: 0x7d5976 8b3d98cb8700 mov edi, dword ptr [0x87cb98]
- ebx: 0x7d597c 8b1d9ccb8700 mov ebx, dword ptr [0x87cb9c]

Follow-up uses of established registers (16 total, 1 bounded):

- edx from 0x7d5952 used at 0x7d595e 03ca add ecx, edx bounded=NO
- edx from 0x7d5952 used at 0x7d5961 3bd1 cmp edx, ecx bounded=NO
- edx from 0x7d5952 used at 0x7d5965 8d0c52 lea ecx, [edx + edx*2] bounded=NO
- edx from 0x7d5952 used at 0x7d5982 42 inc edx bounded=NO
- edx from 0x7d5952 used at 0x7d5985 3bd3 cmp edx, ebx bounded=NO
- ecx from 0x7d5958 used at 0x7d595e 03ca add ecx, edx bounded=NO
- ecx from 0x7d5958 used at 0x7d5961 3bd1 cmp edx, ecx bounded=NO
- ecx from 0x7d5958 used at 0x7d5965 8d0c52 lea ecx, [edx + edx*2] bounded=NO
- ecx from 0x7d5958 used at 0x7d5968 c1e102 shl ecx, 2 bounded=NO
- ecx from 0x7d5958 used at 0x7d596e 83c10c add ecx, 0xc bounded=NO
- ecx from 0x7d5958 used at 0x7d5971 836439fc00 and dword ptr [ecx + edi - 4], 0 bounded=YES
- edi from 0x7d5976 used at 0x7d5983 03df add ebx, edi bounded=NO
- edi from 0x7d5976 used at 0x7d598e 8b7e58 mov edi, dword ptr [esi + 0x58] bounded=NO
- ebx from 0x7d597c used at 0x7d5983 03df add ebx, edi bounded=NO
- ebx from 0x7d597c used at 0x7d5985 3bd3 cmp edx, ebx bounded=NO
- ebx from 0x7d597c used at 0x7d5989 8b5d08 mov ebx, dword ptr [ebp + 8] bounded=NO

## H2 reasons

- bounded record-base write via eax, owner OWNER_RD2, row 0x7d4b2c 836402fc00 and dword ptr [edx + eax - 4], 0
- bounded record-base write via edi, owner OWNER_RD2, row 0x7d4b46 890f mov dword ptr [edi], ecx
- bounded record-base write via ecx, owner OWNER_RD3, row 0x7d5971 836439fc00 and dword ptr [ecx + edi - 4], 0

## Method notes

Write classification includes: mov, movzx, movsx, movsxd, add, sub, adc, sbb, and, or, xor, inc, dec, neg, not, shl, shr, sar, rol, ror, xchg, pop, imul, bts, btr, btc. lea is address-only. Calls are may-clobber boundaries for register lifetime but are still reported.
The evidence script streams the TSV once and writes all three outputs deterministically. Only rows at or above the first caller window start are retained; the corpus is verified monotonic by construction of this bounded design.

## Artifacts

_r325/a/evidence.py, _r325/a/result.txt, _r325/a/SUMMARY_A.md

