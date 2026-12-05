# R377 Card B SUMMARY

- card: S377-R377-B
- role/family/model: executor / hy4 / work/cn:hy4flash-free
- requested turns: 80
- actual harness turns: 20
- runtime claims: none
- output: `_r377/cardB/result.json`, `_r377/cardB/evidence.txt`, `_r377/cardB/SUMMARY_B.md`

## Key result

Card shorthand VAs are 0x10000 low; positive-control byte strings are prefixes of 16-byte reads and pass at derived actual VAs (`0x7cbed3` -> `0x7cced3`, `0x7cbc6a` -> `0x7ccc6a`, `0x7cbffc` -> `0x7ccffc`). H1 is accepted: both 0x7ccc6a and 0x7ccffc are five-argument paths into the same cdecl-style emitter tail at 0x7ccf18, using global 0xb78bb0 and object string-like fields. 0x7ccc6a reaches that tail by `jmp 0x7ccf18`; 0x7ccffc contains its own cdecl `ret c3` at 0x7cd0b3. Direct xrefs before the targets are 2 and 2; all in-sweep direct E8/E9 references are 7 and 2. No runtime branch claim is made.

## Controls and invariants

- file sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (PASS)
- positive controls: all 4 PASS as byte prefixes at derived actual VAs
- negative controls: mid-instruction PASS, 0xdeadbeef unmapped PASS, fabricated symbol zero hits PASS
- invariants: 11/11 PASS
