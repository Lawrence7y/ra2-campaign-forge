# R297-B SUMMARY — 0x7c8e17 vs 0x7c8b3d pairing analysis

Static bytes only; no gamemd.exe launch. All numbers from `_r297/cardB_pairing/result.txt`.

## Exact counts

| Metric | Value |
|---|---|
| TSV instruction rows | 1,392,706 |
| Direct E8 callers of 0x7c8e17 (`new`) | **2,832** |
| Direct E8 callers of 0x7c8b3d (`delete`) | **4,498** |
| Direct callers of fake 0x7c8b3e (neg control) | 0 |
| Direct callers of 0x7c9442 (callee of `new`) | 2 |
| Direct callers of 0x7c93e8 (callee of `delete`) | 172 |
| Caller-address intersection (same E8 site calls both) | **0** |
| `new` caller windows containing a `delete` caller | 1,068 |
| `delete` caller windows containing a `new` caller | 995 |
| Distinct enclosing windows containing both call types | 583 |
| Caller pairs sharing an identical enclosing window | 4,476 |
| `new` sites with a `delete` call within ±40 instructions | 1,036 |
| `delete` sites with a `new` call within ±40 instructions | 1,111 |
| PE byte mismatches across both bodies | 0 |

Shared-window examples (new, del, window): `0x4019ed`/`0x401ad9` in `0x4019e1–0x401ae7`; `0x402050`/`0x402156` in `0x402041–0x402165`; `0x402af7`/`0x402b3a` in `0x402af1–0x402b47`; `0x408b7b`/`0x408c15` in `0x408b43–0x408c28`.

## Ret-bounded bodies (exact bytes from PE, TSV mnemonics)

`0x7c8e17` — 6 instructions, 1 `ret` (imm 0), reads `[esp+8]`, writes nothing:

```
007c8e17  6a01             push    1
007c8e19  ff742408         push    dword ptr [esp + 8]
007c8e1d  e820060000       call    0x7c9442
007c8e22  59               pop     ecx
007c8e23  59               pop     ecx
007c8e24  c3               ret
```

`0x7c8b3d` — 4 instructions, 1 `ret` (imm 0), reads `[esp+4]`, writes nothing:

```
007c8b3d  ff742404         push    dword ptr [esp + 4]
007c8b41  e8a2080000       call    0x7c93e8
007c8b46  59               pop     ecx
007c8b47  c3               ret
```

Both are cdecl-like: caller cleans the stack (`add esp,4` at every example site). `new` pushes a constant `1` plus a size argument `[esp+8]`; `delete` pushes a pointer argument `[esp+4]`. No field slots are touched inside either helper; the only memory operands are stack argument reads. Slot semantics do not mirror: size vs pointer, and no shared slot.

## Argument windows (20 before / 6 after)

**0x5c5990 region → `call 0x7c8b3d` at 0x5c59a8** (delete of a field pointer):

```
5c5990  push esi
5c5991  mov  esi, ecx
5c5993  mov  eax, [esi+4]        ; load pointer from field +4
5c5996  mov  dword [esi], 0x7ee3b0
5c599c  test eax, eax
5c599e  je   0x5c59b7
5c59a0  mov  cl, [esi+0xd]
5c59a3  test cl, cl
5c59a5  je   0x5c59b7
5c59a7  push eax                 ; arg = field +4 pointer
5c59a8  call 0x7c8b3d
5c59ad  add  esp, 4
5c59b0  mov  dword [esi+4], 0    ; zero the field after free
5c59bb  mov  byte [esi+0xd], 0
5c59c1  mov  dword [esi+8], 0
```

**0x5d8752 region → `call 0x7c8e17` at 0x5d8752** (allocation by computed size):

```
5d8730  push ebx
5d8731  push ebp
5d8732  mov  ebp, [esp+0xc]
5d873a  mov  esi, ecx
5d873e  mov  ebx, [esp+0x18]
5d8742  mov  byte [esi+0xc], 0
5d874a  lea  eax, [ebp*4]        ; size = count*4
5d8751  push eax                 ; arg = size
5d8752  call 0x7c8e17
5d8757  add  esp, 4
5d875a  mov  edi, eax
5d8762  mov  byte [esi+0xc], 1
```

**0x5d85b6 region → `call 0x7c8e17` at 0x5d85b6** (same pattern as 0x5d8752):

```
5d8590  push ebx
5d8591  push ebp
5d8592  mov  ebp, [esp+0xc]
5d859a  mov  esi, ecx
5d85a2  mov  ebx, [esp+0x18]
5d85a6  mov  byte [esi+0xc], 0
5d85ae  lea  eax, [ebp*4]        ; size = count*4
5d85b5  push eax                 ; arg = size
5d85b6  call 0x7c8e17
5d85bb  add  esp, 4
5d85be  mov  edi, eax
5d85c6  mov  byte [esi+0xc], 1
```

Comparison: the `delete` site feeds a **pointer loaded from object field `[esi+4]`** and zeros that field afterward; the `new` sites feed a **computed byte count `[ebp*4]`** and store the result into a local `edi`, setting a different field `[esi+0xc]`. Arguments are not mirrored and the object slots differ (`+4`/`+0xd`/`+8` vs `+0xc`).

## Symbols

`symbols.json` contains only RTTI class/vfunc data (988 classes; no flat function-name map). Lookup results:

- 0x7c8e17 → **none**
- 0x7c8b3d → **none**
- 0x7c9442 → **none**
- 0x7c93e8 → **none**

No symbol names the two helpers as a pair.

## Controls

| Control | Result |
|---|---|
| POS1: bytes at 0x7c8e17 start `6a01` | PASS (`6a01ff742408e820`) |
| POS1: 0x7c8b3d present as TSV function start | PASS |
| POS2: 0x5d8752 in `new` caller set | PASS |
| POS2: 0x5c59a8 in `delete` caller set | PASS |
| NEG: fake 0x7c8b3e has zero direct callers | PASS |

SELFCHECK: cited address count 9,487; PE byte mismatch count 0; all controls pass.

## Verdict

**PAIR_VERDICT: INDEPENDENT_UTILITIES**

Rationale (per card's H2 criteria): their caller sets have zero same-address overlap; no helper touches a shared object slot internally; the three argument windows feed different argument kinds (size vs pointer) into different object fields; and no symbol pairs them. They are generic CRT heap utilities (`operator new` / `operator delete`) that callers may use near each other in allocation lifecycle code (1,036/1,111 near-call counts, 583 shared enclosing windows), but there is no static evidence of a dedicated complementary interface on one object field or container. This is a static conclusion only — no runtime pairing is inferred.

## Hashes

| Artifact | SHA-256 |
|---|---|
| ra2bench/gamemd.exe | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| _r281_lead/insn.tsv | `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` |
| _r297/cardB_pairing/evidence.py | `8ba1d75fef8e1dcc5d6f23392832c035e8df1dd140c1375759a4fb7ff6db63b4` |
| _r297/cardB_pairing/result.txt | `a58e1cb68e7a20dbbccc19b584b111453382077cbe074043da2d728553609cfa` |
