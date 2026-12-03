# S295-R19-A SUMMARY (executor hy4flash-free)

## Rebuilt inputs and scope

- Binary `ra2bench/gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (verified).
- Corpus `_r281_lead/insn.tsv` sha256 `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`, 1392706 rows (verified).
- Strict table predicate rebuilt from `out/reverse/symbols.json` RTTI names: `vtable_va` in `0x7ee800..0x7eec00`, seven dword slots in `.text` at offsets 0..24, slot-address set and slot-value set disjoint. Result: **23 strict COL tables**, 161 slot addresses, zero address/value overlap.
- Stores counted only as `mov dword ptr [reg], immediate_table_base` with zero displacement and base in `esi/edi/ecx/ebp/ebx`. One streamed corpus pass; no whole-text detail disassembly; no gamemd.exe launch.

## Store inventory

- **Store count: 80**
- **Owner (base-register) histogram: esi 70, edi 5, ecx 2, ebp 2, ebx 1** (esp 0, eax 0) — matches the round18 lead recompute.
- **Classification histogram: OTHER_REGISTER_BASE 76, THIS_MEMBER 4, STACK_FRAME 0, UNKNOWN 0.**
  - All 70 esi, 5 edi and 1 ebx stores have no stack-frame establishment in their ret/int3-bounded windows; their bases are loaded from `ecx` (this) or memory, so they are object/field owners via a register base, not stack slots.
  - The 2 ecx stores are this-relative member initializations.
  - Both ebp stores are THIS_MEMBER: one is `mov ebp,ecx` followed by `add ebp,0x54`; the other is `lea ebp,[esi+0x494]` (with a prior `lea ebp,[esi+0x464]` in the same window).
- Per-table-base store count is printed in `result_a.txt`: highest counts are `0x7ee8e8 MSAnim` 21, `0x7ee910 MSShapeAnim` 8, `0x7ee814 UnholyAlliance` 3, `0x7ee988 MSBinkAnim` 3, `0x7eeab4 ?$VectorClass@PAVMapStage@@` 3, `0x7eeaf4 ?$VectorClass@PAVMSSfxEntry@@` 4; the remaining tables contribute 1–2 stores each. Full 80-row detail (address, raw bytes, base register, displacement, table, RTTI name, establishment chain) is in `result_a.txt`.

## Two ebp-store windows (verbatim from result_a.txt)

```text
EBP_WINDOWS
  WINDOW 5cf987
    5cf976 8d4c2414 lea ecx, [esp + 0x14]
    5cf97a 894504 mov dword ptr [ebp + 4], eax
    5cf97d 894508 mov dword ptr [ebp + 8], eax
    5cf980 c6450c01 mov byte ptr [ebp + 0xc], 1
    5cf984 88450d mov byte ptr [ebp + 0xd], al
    STORE 5cf987 c7450014eb7e00 mov dword ptr [ebp], 0x7eeb14
    CHAIN 5cf93e 83c554 add ebp, 0x54 -> 5cf8e6 8be9 mov ebp, ecx
  WINDOW 76c3c1
    76c3b2 8dae94040000 lea ebp, [esi + 0x494]
    76c3b8 53 push ebx
    76c3b9 53 push ebx
    76c3ba 8bcd mov ecx, ebp
    76c3bc e84f2e0000 call 0x76f210
    STORE 76c3c1 c7450054ea7e00 mov dword ptr [ebp], 0x7eea54
    CHAIN 76c3b2 8dae94040000 lea ebp, [esi + 0x494] -> 76c33f 8dae64040000 lea ebp, [esi + 0x464]
```

## ebp owner discrimination

- `0x5cf987`: table `0x7eeb14`, RTTI `?$DynamicVectorClass@PAVMapSelection@@`, member at **this+0x54** (`mov ebp,ecx` at `0x5cf8e6`, `add ebp,0x54` at `0x5cf93e`).
- `0x76c3c1`: table `0x7eea54`, RTTI `?$DynamicVectorClass@PAVMSSfxEntry@@`, member at **esi+0x494** (`lea ebp,[esi+0x494]` at `0x76c3b2`, with earlier `lea ebp,[esi+0x464]` at `0x76c33f`).
- Neither has `mov ebp,esp` or `lea ebp,[esp...]` in its window: both are object members, not stack slots.
- The two are in different functions, initialize different RTTI table bases, and use different fixed member offsets (0x54 vs 0x494). They do not share one constructor layout.

## Controls and self-check

- `CONTROL_POSITIVE PASS base=esi table=0x7ee938 bytes=c70638e97e00` (store `0x5cbd8d` recovered with base esi and MSFadeAnim table).
- `CONTROL_NEGATIVE PASS tables=0 stores=0` (fake base `0x7eeb00` yields zero strict tables and zero stores).
- `SELFCHECK cited=251 mismatch=0` (every cited address maps to readable raw binary bytes).
- No orphan processes; no writes outside `_r295/round19/cardA/`.

## Verdict

**OWNER_VERDICT: DISTINCT_OBJECTS**

## Artifact hashes

- `_r295/round19/cardA/evidence_a.py` sha256 `49b334b4128bc4451eb6ffbb32fce1daac083d1a08972043d7891d4ea6d05a5e`
- `_r295/round19/cardA/result_a.txt` sha256 `022f4f1e2f0870151784f1a988283ee0b89433bcba3368bdf2c897fc7dc89700`
