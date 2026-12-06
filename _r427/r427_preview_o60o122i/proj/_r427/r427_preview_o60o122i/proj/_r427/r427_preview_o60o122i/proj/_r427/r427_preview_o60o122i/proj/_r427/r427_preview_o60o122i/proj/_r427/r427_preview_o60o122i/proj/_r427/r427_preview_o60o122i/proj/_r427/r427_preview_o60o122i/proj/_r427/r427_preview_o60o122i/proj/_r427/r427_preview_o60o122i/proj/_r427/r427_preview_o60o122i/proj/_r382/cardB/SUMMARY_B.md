# S382 R382 Card B - SUMMARY

- **Verdict**: **H2** (`qualified=True`, `h1_full=False`); the critical-section structure is static-confirmed, but H1 as worded is refuted because detail-decoded caller indices fall outside the four file-image initialized slots, so the raw bytes distinguish the cases and H2 is selected under the card's definitions.
- **Distinguishing sentence**: Raw-byte evidence affirms H1's structure but refutes its literal 'only the four initialized slots are used' clause: 0x87c368 is exactly 48 dwords past 0x87c2a8, 0x7cd9f5 zero-checks then calls InitializeCriticalSection, 0x7cda56 calls KERNEL32.dll!LeaveCriticalSection through 0x7e11ec, teardown bounds at 0x87c368 with DeleteCriticalSection, yet detail-decoded caller indices {1,2,3,9,11,13,17,18,19,25,27} are not confined to the four file-image nonzero slots {1,9,13,17}; those extra indices stay inside the 48-slot bound and are compatible with the same lazy initializer, while H2's generic-pointer-table claim is ruled out by the resolved import and H3 by the decodes.
- **Target**: `ra2bench/gamemd.exe`, sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (expected `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`), image base `0x400000`.
- **Section proof**: `.text` VA `0x401000..0x7e038d` raw `0x1000` size `0x3e0000`; `.data` VA `0x812000..0xb79be4` raw `0x412000` size `0x6c000`; `file_offset = VA - ImageBase` agrees with pefile at all checked VAs.
- **Byte controls**: 5/5 exact 16-byte matches (0x7cd9f5, 0x7cda56, 0x87c2a8, 0x87c368, 0x7cbed3).
- **Table**: 48 dwords at `0x87c2a8`; nonzero slots `[1, 9, 13, 17]` at file offsets `{'0x87c2ac': '0x47c2ac', '0x87c2cc': '0x47c2cc', '0x87c2dc': '0x47c2dc', '0x87c2ec': '0x47c2ec'}`; `0x87c368 - 0x87c2a8 = 0xc0 = 48*4`.
- **Decodes**: `0x7cd9f5` zero-check `[eax*4+0x87c2a8]` + `call [0x7e11f4]` InitializeCriticalSection; `0x7cda56` `push [eax*4+0x87c2a8]` + `call [0x7e11ec]` LeaveCriticalSection; teardown `cmp esi, 0x87c368` + DeleteCriticalSection.
- **E8 xrefs**: 0x7cda56 raw/detail 71/71; 0x7cd9f5 raw/detail 55/55; detail-decoded caller indices `[1, 2, 3, 9, 11, 13, 17, 18, 19, 25, 27]`; in initialized set `[1, 9, 13, 17]`; outside `[2, 3, 11, 18, 19, 25, 27]`; register/unknown callers 21.
- **Import**: IAT `0x7e11ec` -> `KERNEL32.dll!LeaveCriticalSection` (hint 449), raw IAT bytes `c0f84000`.
- **Controls**: positive True; negative True; invariants 18 (18 PASS).
- **Runtime claims**: none; all conclusions are static raw-file facts.
- **Harness turn count (actual)**: 21.
- **Artifacts**: `result.json`, `evidence.txt`, `SUMMARY_B.md` written by single run of `_r382/cardB/recompute.py`.
