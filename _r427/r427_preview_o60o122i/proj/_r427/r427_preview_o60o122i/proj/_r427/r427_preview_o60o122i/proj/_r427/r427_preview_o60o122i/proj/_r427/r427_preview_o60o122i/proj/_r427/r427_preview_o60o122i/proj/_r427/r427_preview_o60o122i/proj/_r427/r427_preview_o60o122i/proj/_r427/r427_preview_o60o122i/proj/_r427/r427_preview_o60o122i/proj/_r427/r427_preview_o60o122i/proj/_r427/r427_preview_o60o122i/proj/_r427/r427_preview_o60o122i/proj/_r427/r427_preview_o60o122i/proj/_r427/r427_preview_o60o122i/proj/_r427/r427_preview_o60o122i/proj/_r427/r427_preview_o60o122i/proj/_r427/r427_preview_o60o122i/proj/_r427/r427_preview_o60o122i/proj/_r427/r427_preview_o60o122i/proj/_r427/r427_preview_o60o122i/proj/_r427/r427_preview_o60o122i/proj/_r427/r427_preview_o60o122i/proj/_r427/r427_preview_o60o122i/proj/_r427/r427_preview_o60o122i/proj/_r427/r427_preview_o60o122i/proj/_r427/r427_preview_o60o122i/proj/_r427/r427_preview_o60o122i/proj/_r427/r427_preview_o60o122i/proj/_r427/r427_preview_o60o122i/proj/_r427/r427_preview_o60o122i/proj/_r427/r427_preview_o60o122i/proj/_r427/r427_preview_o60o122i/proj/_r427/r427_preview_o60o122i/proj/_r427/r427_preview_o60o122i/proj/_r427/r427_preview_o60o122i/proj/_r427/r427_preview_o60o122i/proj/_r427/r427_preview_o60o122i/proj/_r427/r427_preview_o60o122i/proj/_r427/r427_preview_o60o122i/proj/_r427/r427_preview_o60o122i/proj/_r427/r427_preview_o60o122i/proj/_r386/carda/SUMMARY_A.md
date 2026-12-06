# S386 R386 Card A - SUMMARY_A.md

**Verdict: H2**

Detail decode of 0x7d86d1 reaches ret at 0x7d86e5 within 21 bytes (8 instructions) with zero absolute dword operands and only a direct call to 0x7d7ee0 ([{'ins': '0x7d86dc', 'bytes': 'e8fff7ffff', 'mnemonic': 'call', 'targets': ['0x7d7ee0'], 'indirect': []}]); the 0x7cef82 guarded path contributes only the 0xb781a0 global (mapped .data BSS tail, raw dword count 2) plus stack/FPU ops and a direct call, so under H2 (OR clause) 0x7d86d1 is an unrelated helper merely called from the guarded branch.

## Key results

- file sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (control PASS: True)
- image base: 0x400000; sections: .text[0x401000,0x7e038d), .rdata[0x7e1000,0x811074), .data[0x812000,0xb79be4)
- 0x7d86d1 bounded decode: 8 instructions, 21 bytes consumed, ret at 0x7d86e5, bounded=True, probe-chain refs=[]
- callee absolute operands: []; call/jmp targets: [{"ins": "0x7d86dc", "bytes": "e8fff7ffff", "mnemonic": "call", "targets": ["0x7d7ee0"], "indirect": []}]
- guarded-path absolute operands (0x7cef70..0x7cf050, aligned from 0x7cef00): [{"ins": "0x7cef82", "bytes": "833da081b70001", "mnemonic": "cmp", "op_str": "dword ptr [0xb781a0], 1", "disp": "0xb781a0", "raw_dword_count": 2, "section": ".data_BSS", "note": "BSS tail: no raw bytes at VA"}, {"ins": "0x7cefcc", "bytes": "db2df0c48700", "mnemonic": "fld", "op_str": "xword ptr [0x87c4f0]", "disp": "0x87c4f0", "raw_dword_count": 6, "section": ".data", "note": ""}, {"ins": "0x7ceffd", "bytes": "db2dfac48700", "mnemonic": "fld", "op_str": "xword ptr [0x87c4fa]", "disp": "0x87c4fa", "raw_dword_count": 1, "section": ".data", "note": ""}, {"ins": "0x7cf03f", "bytes": "db2df0c48700", "mnemonic": "fld", "op_str": "xword ptr [0x87c4f0]", "disp": "0x87c4f0", "raw_dword_count": 6, "section": ".data", "note": ""}]
- E8 census: 0x7d86d1 -> [{'site': '0x7cef8f', 'bytes': 'e83d970000'}]; 0x7ceaff -> [{'site': '0x7c8f4b', 'bytes': 'e8af5b0000'}]; 0x7c8f46 -> []
- symbols.json exact-address hits: {"0x7d86d1": [], "0x7cef82": [], "0x7cef8f": [], "0x7ceb0e": [], "0xb781a0": [], "0x7ceaff": [], "0x7c8f46": [], "0x7c8f4b": [], "0x7c8f50": []}

## Controls

- Positive controls: bytes16_0x7d86d1=PASS, bytes16_0x7cef82=PASS, bytes16_0x7ceb0e=PASS, raw_dword_a081b700_count=PASS, sha256=PASS, E8_to_0x7d86d1=PASS
- Negative controls: text_plus_0x10000_reclassified=PASS, deadbeef_unmapped=PASS, fabricated_symbol_zero_hits=PASS, bss_0xb781a0_no_raw_value=PASS, all_e8_hits_detail_verified=PASS, branch_0x7cef70_is_mid_instruction=PASS
- Invariants: 23/23 PASS (all_pass=True)

## Discipline

- One final script run produced result.json, evidence.txt and SUMMARY_A.md under `_r386/carda` only.
- Broad scan was byte-level E8 rel32 census; `detail=True` limited to 256B callee window, 224B branch window and 8B per-hit windows.
- 0x7cef70 is mid-instruction; branch decode anchored at aligned start 0x7cef00 so 0x7cef82 is an exact boundary.
- No gamemd.exe launch; no runtime ordering, call frequency or non-raw values claimed; BSS-only 0xb781a0 was not assigned a raw value.

**Actual harness turn count: 5 (forensics, failed script attempt, initial script run, inspection, final script run).**
