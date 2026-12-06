# S395 Card A - static write census for [0xb782c8]

- Harness turns used at run time: **14**
- Verdict: **H3**
- decoded WRITE destination exists (0x7d06d2), but file image has no initialized dword at the slot (BSS tail); H1 requires a nonzero file-image VA, so H1's exact conjunction fails while H2's read-only premise is also false
- Distinguishing observation: Decoded `mov dword ptr [0xb782c8], eax` at 0x7d06d2 is a static WRITE (capstone R=0/W=1), so H2's read-only premise is false; but the slot VA lies in the .data virtual-only BSS tail with no initialized file bytes, so H1's nonzero-file-VA premise also fails. The write is static; its file-initialized value does not exist.

## Key finding

- `0x7d06d2: a3 c882b700 mov dword ptr [0xb782c8], eax` is a **static WRITE** (detail capstone: R=0, W=1). READs: `0x7d06ca` (8b35...), `0x7d06e2` and `0x7d06e8` (a1...). H2's read-only premise is false.
- The slot VA is in `.data` virtual-only/BSS tail (delta `0x3662c8` > rawsize `0x6c000`): no initialized file bytes exist there. A zero value is a BSS semantic inference, not a literal file-image dword; H1's nonzero-file-VA premise also fails.
- Therefore the exact H1/H2 conjunction is not satisfiable; the honest label is H3, but the write-vs-read question itself is **decided**: a static write exists.

## File / PE controls

- SHA256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (expected `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`, MATCH)
- ImageBase `0x400000`; SizeOfImage `0x796000`
- `.text`: VA `0x401000` VSize `0x3df38d` Raw `0x1000` RSize `0x3e0000`
- `.rdata`: VA `0x7e1000` VSize `0x30074` Raw `0x3e1000` RSize `0x31000`
- `.data`: VA `0x812000` VSize `0x367be4` Raw `0x412000` RSize `0x6c000`
- `.rsrc`: VA `0xb7a000` VSize `0x18128` Raw `0x47e000` RSize `0x19000`
- `.detour`: VA `0xb93000` VSize `0x2718` Raw `0x497000` RSize `0x3000`

## Raw dword hits (LE c8 82 b7 00)

- count 4 at ['0x3d06cc', '0x3d06d3', '0x3d06e3', '0x3d06e9'] (expected 4: MATCH); confined to 0x7d06e8 encoding: False
- off `0x3d06cc` VA `0x7d06cc` sec `.text` around `ffff8b44240c8b35c882b7006a09a3c8` -> absolute_mem/READ/READ; insn 0x7d06ca mov esi, dword ptr [0xb782c8]
- off `0x3d06d3` VA `0x7d06d3` sec `.text` around `35c882b7006a09a3c882b700e87ad3ff` -> absolute_mem/WRITE/WRITE; insn 0x7d06d2 mov dword ptr [0xb782c8], eax
- off `0x3d06e3` VA `0x7d06e3` sec `.text` around `ff598bc6595ec3a1c882b700c3a1c882` -> absolute_mem/READ/READ; insn 0x7d06e2 mov eax, dword ptr [0xb782c8]
- off `0x3d06e9` VA `0x7d06e9` sec `.text` around `c3a1c882b700c3a1c882b70085c0740f` -> absolute_mem/READ/READ; insn 0x7d06e8 mov eax, dword ptr [0xb782c8]
- card literal bytes `00 c8 82 b7`: 0 hits (card hex string `00c882b7` does not occur as bytes)

## Lite scan and detail classification

- `skipdata_false`: instructions=1150117 (card expected 1151117), hits=0 []
- `skipdata_true`: instructions=1394300 (card expected 1151117), hits=4 [{'addr': '0x7d06ca', 'size': 6, 'mnemonic': 'mov', 'op_str': 'esi, dword ptr [0xb782c8]', 'bytes': '8b35c882b700', 'file_offset': '0x3d06ca'}, {'addr': '0x7d06d2', 'size': 5, 'mnemonic': 'mov', 'op_str': 'dword ptr [0xb782c8], eax', 'bytes': 'a3c882b700', 'file_offset': '0x3d06d2'}, {'addr': '0x7d06e2', 'size': 5, 'mnemonic': 'mov', 'op_str': 'eax, dword ptr [0xb782c8]', 'bytes': 'a1c882b700', 'file_offset': '0x3d06e2'}, {'addr': '0x7d06e8', 'size': 5, 'mnemonic': 'mov', 'op_str': 'eax, dword ptr [0xb782c8]', 'bytes': 'a1c882b700', 'file_offset': '0x3d06e8'}]
- detail=True only on bounded windows/hits; decoded exact refs=8, READ=6, WRITE=2, RMW=0
- 0x7d06ca esi, dword ptr [0xb782c8] -> ['absolute_mem:READ']
- 0x7d06d2 dword ptr [0xb782c8], eax -> ['absolute_mem:WRITE']
- 0x7d06e2 eax, dword ptr [0xb782c8] -> ['absolute_mem:READ']
- 0x7d06e8 eax, dword ptr [0xb782c8] -> ['absolute_mem:READ']

## Slot image value

- VA `0xb782c8` -> section `.data:virtual-only` -> off `None`; bytes16 `None`; dword `None`; backed-by-raw=False; plausible VA=True
- Static/PE-derived only; no runtime initializer inferred.

## Symbols and relocations

- token `b782c8`: 0 hits
- token `0xb782c8`: 0 hits
- token `B782C8`: 0 hits
- token `ZZZ_NO_SUCH_B782C8`: 0 hits
- relocation directory present=False va=0x0 size=0x0; pointer hits=0

## Controls and invariants

- sha256_control: **PASS** - 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- imagebase_control: **PASS** - 0x400000
- text_section_control: **PASS** - (4198400, 4096, 4063232)
- data_section_control: **PASS** - (8462336, 4268032, 442368)
- raw_hit_control: **PASS** - ['0x3d06cc', '0x3d06d3', '0x3d06e3', '0x3d06e9']
- decoded_window_control: **PASS** - a1c882b70085c0740fff742404ffd0
- lite_count_card_control: **FAIL** - measured=1150117 card_expected=1151117 (MISMATCH reported honestly; card count is 1000 high)
- lite_count_independently_measured: **PASS** - measured=1150117 reproducible
- card_lite_zero_hit_claim_not_authoritative: **PASS** - skipdata_false hits=0, skipdata_true hits=4; linear scan desynchronises, skipdata recovers refs
- card_file_slot_zero_claim_reinterpreted: **PASS** - VA is in .data virtual-only/BSS tail: no initialized raw bytes; zero is a BSS semantic inference, not a file-image fact
- neglite_raw_derived_not_runtime: **PASS** - all statements qualified as static/file-image/PE-derived; no runtime initializer inferred
- neg_deadbeef_unmapped: **PASS** - off=None
- neg_deadbeef_zero_raw_hits: **PASS** - count=0
- neg_fake_symbol_zero_hits: **PASS** - count=0
- va_off_round_trip: **PASS** - 2/2 mapped round-trips ok; 18/18 unmapped claims expected
- whole_text_detail_avoided: **PASS** - detail=True used only on <=128B windows and hit instructions; whole .text used disasm_lite
- writes_only_under_carda: **PASS** - /home/t628/projects/ra2-campaign-forge/_r395/carda

Card precheck discrepancies reported honestly above; no baselines, gates or FACT_INDEX were modified. All artifacts from one bounded Python pass.
