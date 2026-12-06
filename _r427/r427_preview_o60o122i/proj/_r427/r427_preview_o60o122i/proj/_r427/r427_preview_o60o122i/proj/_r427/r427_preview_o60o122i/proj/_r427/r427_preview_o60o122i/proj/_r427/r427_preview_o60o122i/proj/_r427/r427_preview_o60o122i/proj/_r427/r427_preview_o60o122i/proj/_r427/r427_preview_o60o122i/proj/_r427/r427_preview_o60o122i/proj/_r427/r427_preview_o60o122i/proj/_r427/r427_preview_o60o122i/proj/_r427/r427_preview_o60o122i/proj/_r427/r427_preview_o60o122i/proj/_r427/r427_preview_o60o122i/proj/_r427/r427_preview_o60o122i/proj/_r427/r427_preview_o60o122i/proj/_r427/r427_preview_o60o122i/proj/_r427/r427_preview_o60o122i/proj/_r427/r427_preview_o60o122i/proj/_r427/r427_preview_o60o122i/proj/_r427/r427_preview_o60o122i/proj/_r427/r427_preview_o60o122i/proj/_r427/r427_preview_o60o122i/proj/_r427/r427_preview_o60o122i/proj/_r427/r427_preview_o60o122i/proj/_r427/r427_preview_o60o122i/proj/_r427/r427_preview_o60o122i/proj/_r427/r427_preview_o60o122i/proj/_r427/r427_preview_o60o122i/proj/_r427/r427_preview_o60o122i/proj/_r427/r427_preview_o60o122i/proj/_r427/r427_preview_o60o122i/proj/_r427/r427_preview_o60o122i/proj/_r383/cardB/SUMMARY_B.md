# S383 R383 Card B summary

- role/executor family=hy4 provider=magpie-anthropic model=work/cn:hy4flash-free
- harness turn count (actual): 22 (counted here: initial budget/card read, toolchain/hash probe, hint structure probe, caller summary probe, xref probe, disp32 context probe, script authoring, script execution)
- sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (matches expected)
- PE: image base 0x400000; .text VA[0x401000,0x7e038d) raw 0x1000 size 0x3e0000; .data VA[0x812000,0xb79be4) raw 0x412000 size 0x6c000; VA-ImageBase == pefile offset for all controls.
- five positive byte16 controls: all PASS (see result.json/evidence.txt).
- direct E8 calls to 0x7cda56: 71 (all detail-verified); to 0x7cd9f5: 55 (all detail-verified).
- classifications: {"extra_in_bound": 37, "in_image_initialized": 9, "unknown": 25}; observed immediate indices [1, 2, 3, 9, 11, 13, 17, 18, 19, 25, 27]; file-image nonzero slots [1, 9, 13, 17].
- seven extra indices [2, 3, 11, 18, 19, 25, 27]: all in [0,47]; bounded same-function upstream flags recorded per call site; no alternative scale/offset detected.
- register/unknown callers: 25; 32-byte detail windows recorded; no index asserted from nearby immediates.
- scaled-address scan: 0 lite hits over 845556 instructions; 5 raw disp32 hits, all detail-verified; only base 0x87c2a8 scale 4 offset 0.
- symbols.json exact-address queries: all five recorded; fabricated sentinel zero hits.
- verdict: **H1**. All seven extra immediate indices {2,3,11,18,19,25,27} detail-decode from final push-immediate arguments, each lies in [0,47], and every one of their bounded call-site windows reaches a direct E8 call to 0x7cd9f5 and/or an access to 0x87c2a8/0x87c368 in the same bounded function; the only detail-verified scaled-address expressions use base 0x87c2a8 with scale 4 and zero additive offset. This supports H1 (same lazy population, file-image slots predate the extra writes) and rejects H2 (no second table/scale/offset) and H3 (bounded static evidence is decisive). No runtime ordering or runtime values are claimed.
- all positive controls PASS: True; all negative controls PASS: True; all invariants PASS: True (23 checks).
- no gamemd.exe launch; no runtime claims; wrote only _r383/cardB/result.json, evidence.txt, SUMMARY_B.md.
