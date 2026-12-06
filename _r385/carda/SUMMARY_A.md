# S385 R385 Card A - SUMMARY

- Verdict: **H1**
- Distinguishing sentence: The cmp dword [0xb781a0],1 at 0x7cef82 drives 0x7cef8f: the taken path contains ['0x7d86d1'], and the fallthrough path contains no direct call/global (direct call at 0x7cef8f plus 0x87c4f0 global in the surrounding window); exactly two raw .text dwords reference 0xb781a0 (write 0x7c8f50, read 0x7cef82), and 0x7ceb20 is the sole register-indirect call resolved through GetProcAddress("IsProcessorFeaturePresent").
- Actual harness turn count: 18 (card read, prior-hint inspection, script authoring and iterative bounded-pass corrections; final evidence produced in one analysis run)
- File sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- All positive controls: PASS
- All negative controls: PASS
- All invariants: PASS

## Key raw facts (static only)

- `0x7cef70..0x7cf050` detail decode: 35 instructions; cmp at 0x7cef82 = `833da081b70001`; jcc at 0x7cef89 -> `0x7cef8f`
- Taken path globals=[] indirect_calls=[] direct_calls=['0x7d86d1']
- `0x7ceb0e..0x7ceb22` bytes: `6870987f0050ff1550127e0085c074056a00ffd0c3e999ff`; string at 0x7f9870: `IsProcessorFeaturePresent` (.rdata)
- Raw dword `a0 81 b7 00` hits: ['0x3c8f51', '0x3cef84']; all detail-verified: True
- Branch-target raw dword hits: 0; fabricated symbol hits: 0

Artifacts: `result.json`, `evidence.txt`, `SUMMARY_A.md` under `_r385/carda/` only.
