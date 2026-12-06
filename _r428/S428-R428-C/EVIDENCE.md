# S428-R428-C EVIDENCE

- Task: S428-R428-C (hy4 worker, t628 static-only)
- EXE: `ra2bench/gamemd.exe`
- sha256 expected: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- sha256 actual:   `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (PASS)
- ImageBase: 0x00400000; .text VA 0x00401000 raw 0x1000 size 0x3e0000
- E8 opcode byte candidates in .text: 81715
- Method: single Python pass; coarse scan via bytes.find/mmap; capstone detail=True only on hit sites (<=20-byte windows); no full-section detail disasm.
- Actual rounds: __TO_BE_FILLED_BY_LEAD__
- Elapsed time: __TO_BE_FILLED_BY_LEAD__
- OVERTIME: __TO_BE_FILLED_BY_LEAD__
- Discipline: static-only; no gamemd.exe launch; no runtime inference; no symbol/class guessing.

## Section table

| Name | VA | VirtualSize | RawSize | RawPtr | Characteristics |
|---|---|---|---|---|---|
| .text | 0x00001000 | 0x3df38d | 0x3e0000 | 0x00001000 | 0x60000020 |
| .rdata | 0x003e1000 | 0x030074 | 0x031000 | 0x003e1000 | 0x40000040 |
| .data | 0x00412000 | 0x367be4 | 0x06c000 | 0x00412000 | 0xc0000040 |
| .rsrc | 0x0077a000 | 0x018128 | 0x019000 | 0x0047e000 | 0x40000040 |
| .detour | 0x00793000 | 0x002718 | 0x003000 | 0x00497000 | 0xc0000040 |

## 1. E8 rel32 target scan (.text raw bytes)

| Target | Hit VA | File off | 5 raw bytes | rel32 | computed target | single-insn disasm |
|---|---|---|---|---|---|---|
| 0x0065ca70 | (none) | - | - | - | - | - |
| 0x0047ae10 | 0x00473a1f | 0x73a1f | e8ec730000 | 29676 | 0x0047ae10 | call 0x47ae10; imm=0x0047ae10 |
| 0x0047ae10 | 0x00473a6b | 0x73a6b | e8a0730000 | 29600 | 0x0047ae10 | call 0x47ae10; imm=0x0047ae10 |
| 0x0047ae10 | 0x00473eb9 | 0x73eb9 | e8526f0000 | 28498 | 0x0047ae10 | call 0x47ae10; imm=0x0047ae10 |
| 0x0047ae10 | 0x00473f71 | 0x73f71 | e89a6e0000 | 28314 | 0x0047ae10 | call 0x47ae10; imm=0x0047ae10 |
| 0x0047ae10 | 0x00473fcc | 0x73fcc | e83f6e0000 | 28223 | 0x0047ae10 | call 0x47ae10; imm=0x0047ae10 |
| 0x0047ae10 | 0x0047a9e9 | 0x7a9e9 | e822040000 | 1058 | 0x0047ae10 | call 0x47ae10; imm=0x0047ae10 |
| 0x0047ae10 | 0x0047aa1e | 0x7aa1e | e8ed030000 | 1005 | 0x0047ae10 | call 0x47ae10; imm=0x0047ae10 |
| 0x0065ca71 | (none) | - | - | - | - | - |
| 0x0047ae11 | (none) | - | - | - | - | - |

## 2. 4-byte LE value scan (whole file)

| Target | File off | VA | Section | class | E8 field | before8 | after8 |
|---|---|---|---|---|---|---|---|
| 0x0065ca70 | 0x3e16a8 | 0x007e16a8 | .rdata | data | False | f0d1650040d26500 | 90a57f00a0194000 |
| 0x0065ca70 | 0x3e3a6c | 0x007e3a6c | .rdata | data | False | f0d1650040d26500 | 0000004740bf7f00 |
| 0x0065ca70 | 0x3f0944 | 0x007f0944 | .rdata | data | False | f0d1650040d26500 | c0878000d0d46500 |
| 0x0047ae10 | 0x3e1670 | 0x007e1670 | .rdata | data | False | 5019400040194000 | 50d1650090d16500 |

### Disassembly attempts (hit-1 .. hit-5)

#### 0x0065ca70

- off=0x3e16a8 VA=0x007e16a8
  - k=1: add byte ptr [eax - 0x36], dh size=3 (span_ok=False, imm=False, mem=False)
  - k=2: add byte ptr gs:[eax - 0x36], dh size=4 (span_ok=False, imm=False, mem=False)
  - k=3: shl byte ptr [ebp], cl size=3 (span_ok=False, imm=False, mem=False)
  - k=4: inc eax size=1 (span_ok=False, imm=False, mem=False)
  - k=5: add byte ptr [eax - 0x2e], al size=3 (span_ok=False, imm=False, mem=False)
- off=0x3e3a6c VA=0x007e3a6c
  - k=1: add byte ptr [eax - 0x36], dh size=3 (span_ok=False, imm=False, mem=False)
  - k=2: add byte ptr gs:[eax - 0x36], dh size=4 (span_ok=False, imm=False, mem=False)
  - k=3: shl byte ptr [ebp], cl size=3 (span_ok=False, imm=False, mem=False)
  - k=4: inc eax size=1 (span_ok=False, imm=False, mem=False)
  - k=5: add byte ptr [eax - 0x2e], al size=3 (span_ok=False, imm=False, mem=False)
- off=0x3f0944 VA=0x007f0944
  - k=1: add byte ptr [eax - 0x36], dh size=3 (span_ok=False, imm=False, mem=False)
  - k=2: add byte ptr gs:[eax - 0x36], dh size=4 (span_ok=False, imm=False, mem=False)
  - k=3: shl byte ptr [ebp], cl size=3 (span_ok=False, imm=False, mem=False)
  - k=4: inc eax size=1 (span_ok=False, imm=False, mem=False)
  - k=5: add byte ptr [eax - 0x2e], al size=3 (span_ok=False, imm=False, mem=False)

#### 0x0047ae10

- off=0x3e1670 VA=0x007e1670
  - k=1: add byte ptr [eax], dl size=2 (span_ok=False, imm=False, mem=False)
  - k=2: inc eax size=1 (span_ok=False, imm=False, mem=False)
  - k=3: sbb dword ptr [eax], eax size=3 (span_ok=False, imm=False, mem=False)
  - k=4: inc eax size=1 (span_ok=False, imm=False, mem=False)
  - k=5: add byte ptr [eax + 0x19], al size=3 (span_ok=False, imm=False, mem=False)

### Class counts

- 0x0065ca70: {'data': 3}
- 0x0047ae10: {'data': 1}

Note: an `E8 rel32 field` occurrence encodes rel32==target value; its actual call target is `instrVA+5+value`, NOT the value itself. Listed separately, not counted as a call to the target.

## 4. Controls

- E8[positive] 0x0065ca70: count=0 sites=[]
- E8[positive] 0x0047ae10: count=7 sites=['0x473a1f', '0x473a6b', '0x473eb9', '0x473f71', '0x473fcc', '0x47a9e9', '0x47aa1e']
- E8[negative/wrong-anchor] 0x0065ca71: count=0 sites=[]
- E8[negative/wrong-anchor] 0x0047ae11: count=0 sites=[]
- Positive control result: PASS
- Wrong-anchor equivalence: 0x65ca71 EQUAL; 0x47ae11 NOT equal (control only, not adopted).

## 3. Conclusion table

| Hypothesis | E8 count 0x65ca70 | E8 count 0x47ae10 | LE4 count 0x65ca70 | LE4 count 0x47ae10 | Status |
|---|---|---|---|---|---|
| H1 (0x65ca70 data-only, never E8 target) | 0 | 7 | 3 | 1 | SUPPORTED |
| H2 (0x65ca70 also E8 call target) | 0 | 7 | 3 | 1 | refuted |
| H3 (byte views insufficient / ambiguous) | 0 | 7 | 3 | 1 | not needed |

**Scope qualifier (important):** all 3 LE4 hits for `0x65ca70` lie in `.rdata` (VA `0x7e16a8` = R427's `0x7e1668+0x40`, plus `0x7e3a6c`, `0x7f0944`); there are **zero** LE4 hits for `0x65ca70` inside `.text`, and zero E8 hits there too. So the supported form of H1 is narrower than the card's "appears as data address in .text": within `.text` this value appears in **neither** view; as a 4-byte value it appears only as `.rdata` data (no `mov imm32`/`push imm32`/`lea` instruction site was confirmed — all 3 classified `data`, disassembly attempts hit-1..hit-5 produced no instruction spanning the value). By contrast `0x47ae10` has 7 E8 call sites in `.text` and 1 `.rdata` LE4 data hit. Do not read the LE4 data hits as evidence of an in-.text reference or of function-pointer semantics.
The `E8 rel32 field` class count is 0 for both targets (no hit had a preceding `0xe8` byte); no E8-self-encoding ambiguity was observed in the LE4 scan.

Verdict: H1 SUPPORTED in the narrowed sense above (= never an E8 call target anywhere in `.text`; present as `.rdata` 4-byte data; H2 refuted; H3 not needed).

Still missing: no symbol/class attribution; no runtime confirmation of whether any data reference is consumed as a function pointer; no cross-check of R427 table semantics beyond the byte views above.

No symbol name or class name is asserted. Data references are NOT promoted to function-pointer semantics.

Full raw console log is reproduced below.

```text
=== 0. EXE IDENTITY ===
path=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
size=4825360 bytes
sha256_actual=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha256_expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha256_match=PASS
ImageBase=0x00400000
=== SECTION TABLE (pefile) ===
| Name | VA | VirtualSize | RawSize | RawPtr | Characteristics |
|---|---|---|---|---|---|
| .text | 0x00001000 | 0x3df38d | 0x3e0000 | 0x00001000 | 0x60000020 |
| .rdata | 0x003e1000 | 0x030074 | 0x031000 | 0x003e1000 | 0x40000040 |
| .data | 0x00412000 | 0x367be4 | 0x06c000 | 0x00412000 | 0xc0000040 |
| .rsrc | 0x0077a000 | 0x018128 | 0x019000 | 0x0047e000 | 0x40000040 |
| .detour | 0x00793000 | 0x002718 | 0x003000 | 0x00497000 | 0xc0000040 |
TEXT: VA=0x00401000 rawptr=0x00001000 rawsize=0x3e0000

=== 1. E8 rel32 TARGET SCAN (.text raw bytes) ===
E8 opcode byte candidates in .text raw = 81715

--- E8 target 0x0065ca70: HITS=0 ---

--- E8 target 0x0047ae10: HITS=7 ---
  VA=0x00473a1f off=0x73a1f raw=e8ec730000 rel32=29676 computed_target=0x0047ae10 disasm=[call 0x47ae10; imm=0x0047ae10] check=0x0047ae10
  VA=0x00473a6b off=0x73a6b raw=e8a0730000 rel32=29600 computed_target=0x0047ae10 disasm=[call 0x47ae10; imm=0x0047ae10] check=0x0047ae10
  VA=0x00473eb9 off=0x73eb9 raw=e8526f0000 rel32=28498 computed_target=0x0047ae10 disasm=[call 0x47ae10; imm=0x0047ae10] check=0x0047ae10
  VA=0x00473f71 off=0x73f71 raw=e89a6e0000 rel32=28314 computed_target=0x0047ae10 disasm=[call 0x47ae10; imm=0x0047ae10] check=0x0047ae10
  VA=0x00473fcc off=0x73fcc raw=e83f6e0000 rel32=28223 computed_target=0x0047ae10 disasm=[call 0x47ae10; imm=0x0047ae10] check=0x0047ae10
  VA=0x0047a9e9 off=0x7a9e9 raw=e822040000 rel32=1058 computed_target=0x0047ae10 disasm=[call 0x47ae10; imm=0x0047ae10] check=0x0047ae10
  VA=0x0047aa1e off=0x7aa1e raw=e8ed030000 rel32=1005 computed_target=0x0047ae10 disasm=[call 0x47ae10; imm=0x0047ae10] check=0x0047ae10

--- E8 target 0x0065ca71: HITS=0 ---

--- E8 target 0x0047ae11: HITS=0 ---

=== 2. 4-BYTE LITTLE-ENDIAN VALUE SCAN (whole file) ===

--- VALUE 0x0065ca70 LE=70ca6500: HITS=3 ---
  off=0x3e16a8 VA=0x007e16a8 sec=.rdata class=data e8_field=False
    before8=f0d1650040d26500 after8=90a57f00a0194000
    k=1: add byte ptr [eax - 0x36], dh size=3 (span_ok=False, imm=False, mem=False)
    k=2: add byte ptr gs:[eax - 0x36], dh size=4 (span_ok=False, imm=False, mem=False)
    k=3: shl byte ptr [ebp], cl size=3 (span_ok=False, imm=False, mem=False)
    k=4: inc eax size=1 (span_ok=False, imm=False, mem=False)
    k=5: add byte ptr [eax - 0x2e], al size=3 (span_ok=False, imm=False, mem=False)
  off=0x3e3a6c VA=0x007e3a6c sec=.rdata class=data e8_field=False
    before8=f0d1650040d26500 after8=0000004740bf7f00
    k=1: add byte ptr [eax - 0x36], dh size=3 (span_ok=False, imm=False, mem=False)
    k=2: add byte ptr gs:[eax - 0x36], dh size=4 (span_ok=False, imm=False, mem=False)
    k=3: shl byte ptr [ebp], cl size=3 (span_ok=False, imm=False, mem=False)
    k=4: inc eax size=1 (span_ok=False, imm=False, mem=False)
    k=5: add byte ptr [eax - 0x2e], al size=3 (span_ok=False, imm=False, mem=False)
  off=0x3f0944 VA=0x007f0944 sec=.rdata class=data e8_field=False
    before8=f0d1650040d26500 after8=c0878000d0d46500
    k=1: add byte ptr [eax - 0x36], dh size=3 (span_ok=False, imm=False, mem=False)
    k=2: add byte ptr gs:[eax - 0x36], dh size=4 (span_ok=False, imm=False, mem=False)
    k=3: shl byte ptr [ebp], cl size=3 (span_ok=False, imm=False, mem=False)
    k=4: inc eax size=1 (span_ok=False, imm=False, mem=False)
    k=5: add byte ptr [eax - 0x2e], al size=3 (span_ok=False, imm=False, mem=False)
  CLASS COUNTS: {'data': 3}

--- VALUE 0x0047ae10 LE=10ae4700: HITS=1 ---
  off=0x3e1670 VA=0x007e1670 sec=.rdata class=data e8_field=False
    before8=5019400040194000 after8=50d1650090d16500
    k=1: add byte ptr [eax], dl size=2 (span_ok=False, imm=False, mem=False)
    k=2: inc eax size=1 (span_ok=False, imm=False, mem=False)
    k=3: sbb dword ptr [eax], eax size=3 (span_ok=False, imm=False, mem=False)
    k=4: inc eax size=1 (span_ok=False, imm=False, mem=False)
    k=5: add byte ptr [eax + 0x19], al size=3 (span_ok=False, imm=False, mem=False)
  CLASS COUNTS: {'data': 1}

=== 4. CONTROLS ===
  E8[positive(correct anchor)] 0x0065ca70 count=0 sites=[]
  E8[positive(correct anchor)] 0x0047ae10 count=7 sites=['0x473a1f', '0x473a6b', '0x473eb9', '0x473f71', '0x473fcc', '0x47a9e9', '0x47aa1e']
  E8[negative(wrong anchor)] 0x0065ca71 count=0 sites=[]
  E8[negative(wrong anchor)] 0x0047ae11 count=0 sites=[]
  POSITIVE CONTROL (0x47ae10>0 and 0x65ca70==0): PASS
  WRONG-ANCHOR EQUIVALENCE: 0x65ca70 vs 0x65ca71 -> counts_equal; 0x47ae10 vs 0x47ae11 -> NOT equivalent
  (wrong anchors are control only, not evidence of semantics)

=== 3. HYPOTHESIS CONCLUSION ===
  0x65ca70: E8_hits=0, LE4_hits=3
  0x47ae10: E8_hits=7, LE4_hits=1
  VERDICT: H1 SUPPORTED (0x65ca70 has zero E8 call sites yet >=1 4-byte value reference); H2 refuted; H3 not needed
  NO SYMBOL/CLASS NAME ASSERTED. Data reference is NOT promoted to function pointer semantics.

ELAPSED_SEC=0.98
```

## 主会话回填（实测调度结果）
- 实际轮次: 13
- 耗时: 2.18 min
- OVERTIME: No
- 主会话复算结论: verify_cards.py 45/45 PASS（A/B/C 合并），recompute_baseline.py 28/28 PASS
