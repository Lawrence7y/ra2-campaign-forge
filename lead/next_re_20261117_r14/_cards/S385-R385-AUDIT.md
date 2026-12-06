# S385 R385 Cross-family audit - cards A and B

You are a short read-only cross-family auditor on t628. Turn limit 65. Do not launch gamemd.exe. Do not write anywhere except /home/t628/projects/ra2-campaign-forge/_r385/audit/result.json and /home/t628/projects/ra2-campaign-forge/_r385/audit/evidence.txt. Do not edit baselines, gates, FACT_INDEX or either card's artifacts.

Your job: independently verify, from the raw file ra2bench/gamemd.exe, the following claimed evidence. Use one bounded Python pass with pefile plus capstone detail on narrow windows only; never whole-text detail=True. Report every claim as PASS/FAIL/QUALIFIED with exact bytes or instruction addresses.

Card A claims (see _r385/carda/result.json and SUMMARY_A.md):
A1 0x7cef82 = cmp dword ptr [0xb781a0],1 bytes 833da081b70001; 0x7cef89 = je 0x7cef8f bytes 7404.
A2 The je taken path contains a direct call to 0x7d86d1; fallthrough path has no direct call/global.
A3 Raw little-endian dword a081b700 occurs exactly 2 times in the whole file; both are .text consumers: a write at 0x7c8f50 (a3a081b700) and a read at 0x7cef82 (833da081b70001).
A4 0x7ceb0e..0x7ceb22 decodes push 0x7f9870 / push eax / call [0x7e1250] / test / je / push 0 / call eax (0x7ceb20) / ret; 0x7f9870 is ASCII IsProcessorFeaturePresent in .rdata; 0x7e1250 resolves via PE import table to KERNEL32.dll!GetProcAddress.

Card B claims (see _r385/cardb/result.json and SUMMARY_B.md):
B1 Raw E8 census: 71 sites target 0x7cda56, 55 target 0x7cd9f5, computed from each E8 instruction's own address plus 5 plus rel32.
B2 The 19 residual sites are those whose 96-byte lookback lacks both 0x87c2a8/0x87c368 raw dwords and any direct-E8 rel32 encoding of 0x7cd9f5. Independently list the 19 addresses.
B3 H2 byte evidence: 0x7d94b5 contains 8d0c9d808ab700 (lea ecx,[0xb78a80]) inside a bounded function window of a residual site, and 0xb78a80 is a distinct absolute index base from 0x87c2a8. Also check 0x7cdc93 bytes 80a43d78ffffff00 and 0x7d4b50 bytes 836402fc00; state what instruction each actually decodes to at an aligned start.
B4 Card B internal invariant 'data_bss_tail_no_raw' = FAIL because .data raw-mapped VA end is 0x87e000 but virtual end is 0xb79be4. State whether this invalidates any of B1-B3 (it probably only reflects the BSS tail).

Global controls:
- sha256 of gamemd.exe must be 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- bytes16 at 0x7cda56 = 558bec8b4508ff3485a8c28700ff15ec; bytes16 at 0x7cd9f5 = 558bec8b450856833c85a8c28700008d; bytes16 at 0x87c2a8 = 000000003882b7000000000000000000.
- 0xdeadbeef must be unmapped; adding 0x10000 to a .text VA must not be counted as a site; fabricated symbol must have zero hits in out/reverse/symbols.json.

Deliverable: audit/result.json with fields claims (list of id, status, evidence), global_controls, overall, actual_turn_count. Write evidence.txt with compact reproducible output. Be adversarial: if a card's wording overstates its bytes (e.g. 'global or indirect' when only a direct call exists), mark QUALIFIED and state the precise correction. Do not trust the card JSON as evidence; recompute from the raw file.
