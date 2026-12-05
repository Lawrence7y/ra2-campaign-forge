# R372 Card A — dword array consumers at `0xb78bbc` / `0xb78bc0`

**Verdict: H1** — registry cleanup/dispatch. Exact code references include base and end loads, a dword-pointer loop terminal, and array entries loaded as values and used as indirect call targets.

## Inputs and method
- `ra2bench/gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`, size 4,825,360.
- `out/reverse/symbols.json` sha256 `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`, 988 classes.
- PE image base `0x400000`. `capstone 5.0.7`, `pefile 2024.8.26`, Python 3.13.5.
- VA→file-offset mapping uses virtual-size/raw-size intersection; a VA exactly at a section end is rejected (5/5 controls rejected). The globals `0xb78bbc` and `0xb78bc0` fall in virtual-only `.data` (BSS) and have **no file offset** — expected, and explicitly separated from their *code operand* VA references.
- Bounded `disasm_lite`: 62 chunks of 64 KiB, 32-byte overlap, 1,152,788 unique instructions. Pure linear decode desynchronizes at `0x7c6d91` on embedded data; the missing xrefs were recovered by seeding `disasm_lite` from each raw `disp32` slot (instruction start = slot−2), with 512-byte bounded forward windows. `detail=True` used only on 15 windows of ≤256 bytes, all with byte-slice roundtrip OK.

## Strongest exact byte evidence

### R371 append body (recomputed from disk, `0x7c970c`–`0x7c978a`)
- `0x7c9724` `8b0dbc8bb700` `mov ecx, dword ptr [0xb78bbc]` — load end pointer.
- `0x7c9776` `8901` `mov dword ptr [ecx], eax` — write caller value through end pointer.
- `0x7c9778` `8305bc8bb70004` `add dword ptr [0xb78bbc], 4` — increment end pointer by 4. **Positive control PASS at exact address.**
- `0x7c975b` `2b0dc08bb700` `sub ecx, dword ptr [0xb78bc0]`; `0x7c9766` `c1f902` `sar ecx,2`; `0x7c9769` `8d0c88` `lea ecx,[eax+ecx*4]`; `0x7c976c` `890dbc8bb700` `mov [0xb78bbc],ecx` — reallocation path.
- Base pointer exact load: `0x7c971d` `8b15c08bb700` `mov edx, dword ptr [0xb78bc0]`. **Positive control PASS.**

### Consumer loop (outside R371 body)
- `0x7cbe56` `a1c08bb700` `mov eax, dword ptr [0xb78bc0]` — load base.
- `0x7cbe5f` `8b0dbc8bb700` `mov ecx, dword ptr [0xb78bbc]` — load end.
- `0x7cbe69` `cmp esi, eax` — loop terminal against base-derived limit.
- `0x7cbe78` `3b35c08bb700` `cmp esi, dword ptr [0xb78bc0]` — loop terminal reloading base.
- `0x7cbe6d` `8b06` `mov eax, dword ptr [esi]` — **load array entry as value**.
- `0x7cbe6f` `85c0` `test eax, eax` — null check.
- `0x7cbe73` `ffd0` `call eax` — **indirect call through loaded array entry**.
- Second iteration: `0x7cbede` `8b06` `mov eax, dword ptr [esi]`; `0x7cbee0` `85c0`; `0x7cbee4` `ffd0` `call eax`.

Exact register derivation chain (from `derived_indirect`, 3 total):
`0x7cbe56 mov eax,[0xb78bc0]` → `0x7cbe5b test eax,eax` → `0x7cbe69 cmp esi,eax` → `0x7cbe6d mov eax,[esi]` → `0x7cbe6f test eax,eax` → `0x7cbe73 call eax`. A second chain repeats at `0x7cbede`→`0xcbee4 call eax`. This is cleanup/dispatch: each dword is treated as a callable pointer and invoked if non-null.

### Allocator/zero-init cluster
- `0x7c97a9` `a3c08bb700` `mov [0xb78bc0], eax` (base assignment).
- `0x7c97bd` `832000` `and dword ptr [eax], 0` (zero first element).
- `0x7c97c0` `a1c08bb700` `mov eax,[0xb78bc0]`; `0x7c97c5` `a3bc8bb700` `mov [0xb78bbc],eax` (end = base).

## Counts and invariants (all PASS)
- Exact code xrefs: 19 total (`0xb78bbc` 7, `0xb78bc0` 12). 4 are misaligned-lite artifacts excluded after detail crosscheck; 15 detail windows, all roundtrip OK.
- Outside R371 anchor: 6 windows; classifications include reader, compare/loop terminal, allocator/argument setup, and 3 derived array-entry indirect calls.
- Raw little-endian dword slots over whole mapped file: `0xb78bbc` 6/6 code operands; `0xb78bc0` 9/10 code operands, 1 unclassified data slot (`0x3cbe57`, immediate in `mov bh,0xb7`).
- Derived indirect calls from loaded array entries: **3** (all in consumer loop). Derived count scope: all 15 detail windows, every `call/jmp` with register/memory operand, chain restricted between global load and transfer.
- Negative controls: `0xb78bbd`, `0xb78bbe`, `0xdeadbeef` — zero exact operand hits; fake symbol name — zero hits.
- `symbols.json`: scalar hits 0 and vfunc membership 0 for all four targets. Absence from symbols.json is **not** evidence against vtable/object-model status.
- All 16 invariants PASS (`result.json` `invariants`).

## VA vs RVA note
All instruction addresses above are VAs (image base `0x400000`). The code references encode the globals as **absolute 32-bit VA disp32** (`bc8bb700` = `0xb78bbc`, `c08bb700` = `0xb78bc0` little-endian), not RVAs. The globals themselves are virtual-only `.data` slots and intentionally have no file offset.

## Missing evidence
None for H1. All distinguishing observations (base/end loads, compare/loop over dwords, indirect call through loaded entry) are present as exact decoded operands with byte roundtrip.

## Harness turn count
Actual harness turns used for this card: **17** (including initial card read, environment survey, script authoring, debugging iterations, and final artifact generation).
