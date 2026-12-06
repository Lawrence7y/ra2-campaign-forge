# S390 R390-A SUMMARY (executor hy4, work/cn:hy4flash-free)

**Harness turn count: 7**

## Verdict: H2

Each caller has its own push/mov argument setup in the 32 bytes before the call (`ff7508`+`56` at 0x7d9679; `8b11`+`8bfb`+`57` at 0x7d94ad) whose bytes do not reproduce its own callee's prologue; a `ret` (0x7d9600 / 0x7d94c3) terminates the span before the callee entry, which lies outside the caller window, and no stack-frame byte pattern is shared across caller and callee. The two are separate callers into the four-entry family, not a nested single function.

## Key controls
- sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` -> PASS
- sections: .text VA=0x401000 raw=0x1000 rsize=0x3e0000 PASS; .rdata VA=0x7e1000 raw=0x3e1000 rsize=0x31000 PASS
- positive controls: 0x7d9679=PASS, 0x7d94ad=PASS, 0x7d94c4=PASS, 0x7d96a8=PASS
- rel32: 0x7d9679 bytes=e846feffff 0x7d967e + (-442) = 0x7d94c4 -> 0x7d94c4 PASS; 0x7d94ad bytes=e8f6010000 0x7d94b2 + (502) = 0x7d96a8 -> 0x7d96a8 PASS
- negative controls: 0x7d9679+0x10000=PASS, 0x7d94ad+0x10000=PASS, 0x7d94c4+0x10000=PASS, 0x7d96a8+0x10000=PASS, 0xdeadbeef=PASS, fabricated_symbol=PASS, rel32_recompute_0x7d9679=PASS, rel32_recompute_0x7d94ad=PASS
- invariants: file_sha256_matches=PASS, section_map_matches=PASS, positive_controls_all_match=PASS, rel32_targets_recomputed=PASS, bounded_decode_clean=PASS, callee_prologue_decode_clean=PASS, negative_controls_all_pass=PASS, symbol_fabricated_name_zero_hits=PASS, no_runtime_claims=PASS, writes_confined_to__r390_carda=PASS

## Exact call instructions and pre-call setup
- 0x7d9679 -> 0x7d94c4: call_anchor=[{"address": "0x7d9679", "bytes": "e846feffff", "mnemonic": "call", "op_str": "0x7d94c4"}]; arg_setup=[{"address": "0x7d9675", "bytes": "ff7508", "mnemonic": "push", "op_str": "dword ptr [ebp + 8]"}, {"address": "0x7d9678", "bytes": "56", "mnemonic": "push", "op_str": "esi"}]; pre128_frame=[{"address": "0x7d9601", "bytes": "55", "mnemonic": "push", "op_str": "ebp"}, {"address": "0x7d9602", "bytes": "8bec", "mnemonic": "mov", "op_str": "ebp, esp"}]; span ret/leave=[{"address": "0x7d953f", "bytes": "c3", "mnemonic": "ret", "op_str": ""}, {"address": "0x7d95be", "bytes": "c3", "mnemonic": "ret", "op_str": ""}, {"address": "0x7d95e9", "bytes": "c3", "mnemonic": "ret", "op_str": ""}, {"address": "0x7d9600", "bytes": "c3", "mnemonic": "ret", "op_str": ""}]
- 0x7d94ad -> 0x7d96a8: call_anchor=[{"address": "0x7d94ad", "bytes": "e8f6010000", "mnemonic": "call", "op_str": "0x7d96a8"}]; arg_setup=[{"address": "0x7d949e", "bytes": "8b11", "mnemonic": "mov", "op_str": "edx, dword ptr [ecx]"}, {"address": "0x7d94aa", "bytes": "8bfb", "mnemonic": "mov", "op_str": "edi, ebx"}, {"address": "0x7d94ac", "bytes": "57", "mnemonic": "push", "op_str": "edi"}]; pre128_frame=[]; span ret/leave=[{"address": "0x7d94c3", "bytes": "c3", "mnemonic": "ret", "op_str": ""}, {"address": "0x7d953f", "bytes": "c3", "mnemonic": "ret", "op_str": ""}, {"address": "0x7d95be", "bytes": "c3", "mnemonic": "ret", "op_str": ""}, {"address": "0x7d95e9", "bytes": "c3", "mnemonic": "ret", "op_str": ""}, {"address": "0x7d9600", "bytes": "c3", "mnemonic": "ret", "op_str": ""}, {"address": "0x7d96a7", "bytes": "c3", "mnemonic": "ret", "op_str": ""}]

## Distinguishing window
- 0x7d9679: bytes 0x7d9640..0x7d96c0 (256B), call anchor `e846feffff`.
- 0x7d94ad: bytes 0x7d9474..0x7d94f4 (256B), call anchor `e8f6010000`.
- Separator: 32-byte pre-call push/mov setup versus callee prologue bytes; presence/absence of ret|leave in the span and of a shared frame.

Full instruction listings: `evidence.txt`; structured fields: `result.json`.
No runtime values, call frequencies or register states are asserted.
