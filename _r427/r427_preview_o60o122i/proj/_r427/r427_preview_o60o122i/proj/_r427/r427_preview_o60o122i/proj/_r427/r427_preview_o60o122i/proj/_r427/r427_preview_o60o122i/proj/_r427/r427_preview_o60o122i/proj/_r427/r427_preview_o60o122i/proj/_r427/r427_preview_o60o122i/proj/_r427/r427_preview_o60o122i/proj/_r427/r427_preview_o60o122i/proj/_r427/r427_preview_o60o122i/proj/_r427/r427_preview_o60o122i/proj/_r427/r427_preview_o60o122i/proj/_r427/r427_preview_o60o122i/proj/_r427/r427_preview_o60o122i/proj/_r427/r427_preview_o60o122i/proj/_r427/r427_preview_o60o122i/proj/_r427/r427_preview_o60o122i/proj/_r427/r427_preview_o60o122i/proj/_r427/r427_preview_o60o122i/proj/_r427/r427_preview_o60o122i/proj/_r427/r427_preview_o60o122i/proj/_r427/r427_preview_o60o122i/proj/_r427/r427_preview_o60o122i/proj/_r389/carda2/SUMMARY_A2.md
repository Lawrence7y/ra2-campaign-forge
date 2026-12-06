# S389 R389 A2 - rel32 caller scan corrected method

## Verdict: **H1**

disasm_lite over .text yields 11 direct rel32 call/jmp instructions whose computed targets equal the four entry VAs, each confirmed by bounded detail decode; therefore direct rel32 callers DO exist in the raw image, contrary to the absolute-dword census.

## File hash and section mapping proof
- `ra2bench/gamemd.exe` sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (expected `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`, match=True)
- ImageBase `0x400000`; `.text` VA `0x401000` raw `0x1000` rsize `0x3e0000` vsize `0x3df38d`; `.rdata` VA `0x7e1000` raw `0x3e1000` rsize `0x31000`
- Method: `capstone 5.0.7` / `pefile 2024.8.26`, `Cs(CS_ARCH_X86, CS_MODE_32)`, `disasm_lite` over 62 x 64KB chunks starting at `0x401000 + offset`; detail=True only on 48-byte windows around hits.

## Positive control bytes16 (all MATCH)
- `0x7d94c4`: `8b4c2404563b0d808bb7005773558bc1` = `MATCH`
- `0x7d9601`: `558bec5332dbf6450c0856740380c320` = `MATCH`
- `0x7d96a8`: `8b442404538bc883e01fc1f90556578b` = `MATCH`
- `0x7d9707`: `8b4424048bc883e01fc1f9058d04c08b` = `MATCH`

## Full rel32 caller list (all four entries)
| target | caller | mnemonic | op_str | detail_verified |
|---|---|---|---|---|
| `0x7d94c4` | `0x7d5647` | `call` | `0x7d94c4` | True |
| `0x7d94c4` | `0x7d9679` | `call` | `0x7d94c4` | True |
| `0x7d96a8` | `0x7d2a9e` | `call` | `0x7d96a8` | True |
| `0x7d96a8` | `0x7d3101` | `call` | `0x7d96a8` | True |
| `0x7d96a8` | `0x7d7662` | `call` | `0x7d96a8` | True |
| `0x7d96a8` | `0x7d94ad` | `call` | `0x7d96a8` | True |
| `0x7d9707` | `0x7d2aac` | `call` | `0x7d9707` | True |
| `0x7d9707` | `0x7d3148` | `call` | `0x7d9707` | True |
| `0x7d9707` | `0x7d570c` | `call` | `0x7d9707` | True |
| `0x7d9707` | `0x7d7678` | `call` | `0x7d9707` | True |
| `0x7d9707` | `0x7d969a` | `call` | `0x7d9707` | True |
- total hits: 11; every hit detail-decoded in a 48-byte window (24 before/24 after) and confirmed at the exact caller VA (full listings in `evidence.txt`).
- `0x7d94c4`: expected ['0x7d5647', '0x7d9679'], found ['0x7d5647', '0x7d9679']
- `0x7d9601`: expected [], found []
- `0x7d96a8`: expected ['0x7d2a9e', '0x7d3101', '0x7d7662', '0x7d94ad'], found ['0x7d2a9e', '0x7d3101', '0x7d7662', '0x7d94ad']
- `0x7d9707`: expected ['0x7d2aac', '0x7d3148', '0x7d570c', '0x7d7678', '0x7d969a'], found ['0x7d2aac', '0x7d3148', '0x7d570c', '0x7d7678', '0x7d969a']

## Negative controls
- `entry + 0x10000` targets ['0x7e94c4', '0x7e9601', '0x7e96a8', '0x7e9707'] -> 0 rel32 hits (required 0).
- `0xdeadbeef` mapped=False, rel32 hits=0 (required unmapped / 0).
- fabricated symbol `__R389_FABRICATED_NEVER_EXISTS_R389_A2__` hits=0 (required 0).
- every rel32 hit detail-verified before counting: True.
- no raw-derived inference labelled as a runtime fact; no runtime values or call frequency asserted.

## symbols.json check
- size=531890 bytes; top-level keys=['source', 'image_base', 'text_sha256', 'diagnostics', 'classes']; address-bearing records scanned=0.
- exact-address hits at callers=[]; near hits within 16 bytes=[]; fabricated names rejected.

## Invariants
- **PASS** `INV_EXE_SHA256` - 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- **PASS** `INV_IMAGEBASE` - 0x400000
- **PASS** `INV_SECTION_MAP` - {".text": {"va": "0x401000", "raw": "0x1000", "rsize": "0x3e0000", "vsize": "0x3df38d"}, ".rdata": {"va": "0x7e1000", "raw": "0x3e1000", "rsize": "0x31000", "vsize": "0x30074"}, ".data": {"va": "0x812000", "raw": "0x412000", "rsize": "0x6c000", "vsize": "0x367be4"}, ".rsrc": {"va": "0xb7a000", "raw": "0x47e000", "rsize": "0x19000", "vsize": "0x18128"}, ".detour": {"va": "0xb93000", "raw": "0x497000", "rsize": "0x3000", "vsize": "0x2718"}}
- **PASS** `INV_POSITIVE_BYTES` - {"0x7d94c4": {"expected": "8b4c2404563b0d808bb7005773558bc1", "actual": "8b4c2404563b0d808bb7005773558bc1", "match": true, "file_offset": "0x3d94c4"}, "0x7d9601": {"expected": "558bec5332dbf6450c0856740380c320", "actual": "558bec5332dbf6450c0856740380c320", "match": true, "file_offset": "0x3d9601"}, "0x7d96a8": {"expected": "8b442404538bc883e01fc1f90556578b", "actual": "8b442404538bc883e01fc1f90556578b", "match": true, "file_offset": "0x3d96a8"}, "0x7d9707": {"expected": "8b4424048bc883e01fc1f9058d04c08b", "actual": "8b4424048bc883e01fc1f9058d04c08b", "match": true, "file_offset": "0x3d9707"}}
- **PASS** `INV_FULL_LITE_SCAN` - chunks=62
- **PASS** `INV_EXPECTED_CALLERS` - expected=['0x7d2a9e', '0x7d2aac', '0x7d3101', '0x7d3148', '0x7d5647', '0x7d570c', '0x7d7662', '0x7d7678', '0x7d94ad', '0x7d9679', '0x7d969a'] got=['0x7d2a9e', '0x7d2aac', '0x7d3101', '0x7d3148', '0x7d5647', '0x7d570c', '0x7d7662', '0x7d7678', '0x7d94ad', '0x7d9679', '0x7d969a']
- **PASS** `INV_DETAIL_VERIFIED` - hits=11 verified=11
- **PASS** `INV_NEG_SHIFT_ZERO` - shift_hits=0
- **PASS** `INV_DEADBEEF_UNMAPPED` - offset=None
- **PASS** `INV_NEG_DEADBEEF_ZERO` - hits=0
- **PASS** `INV_FAB_NAME_ZERO` - fabricated_substrings=0/0
- **PASS** `INV_STATIC_ONLY` - All claims derived from static bytes/disassembly; no runtime values or call frequency asserted.

## Scope
- Static analysis only. `gamemd.exe` was not launched; no dynamic injection or runtime sampling.
- Actual harness turn count at generation: **5**.
