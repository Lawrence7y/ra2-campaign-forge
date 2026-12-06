# S377 R377 Card C Summary

- Role: executor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free.
- Requested budget: 80 turns. Actual harness turns used: 9.
- Static only; gamemd.exe was not launched; no runtime claims.
- Target: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- SHA-256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (PASS).
- Mapping: .text RVA 0x1000 and raw pointer 0x1000, so raw offset = VA - 0x400000 inside .text.
- Positive controls: {"sha256_matches": true, "bytes16_0x7cbed3": true, "bytes16_0x7cced3": true, "bytes16_0x7cbe81": true, "bytes16_0x7cbe92": true}
- Negative controls: {"reject_plus_0x10000_correction": true, "deadbeef_unmapped": true, "fabricated_symbol": "R377_C_FABRICATED_DIAGNOSTIC_EMITTER_7CCC6A", "fabricated_symbol_hits": 0, "fabricated_symbol_zero_hits": true}

## Literal-VA byte resynchronization

- 0x7cbed3 bytes16 = 568b7424083b74240c730d8b0685c074; decodes as a dword-array callback walker: push esi; mov esi,[esp+8]; cmp esi,[esp+0xc]; loop mov eax,[esi]; test eax,eax; call eax; add esi,4; ret.
- 0x7cced3 bytes16 = ff7514a1ac8bb700a3b08bb7008b450c; decodes as a global-copy helper: push [ebp+0x14]; mov eax,[0xb78bac]; mov [0xb78bb0],eax; push [ebp+0x10]; push 1; push [eax+0x18]; jmp 0x7ccc6a.
- 0x7cbee0 bytes16 = 85c07402ffd083c604ebed5ec3558bec; 0x7cbea8 bytes16 = e81d0000005fc3ff742408893d0482b7; 0x7cbecb bytes16 = 0de8851b000059c3568b7424083b7424.
- 0x7cbecb is not an aligned instruction start: the aligned call starts at 0x7cbeca (6a0d e8851b0000 59 c3), and 0x7cbecb is the interior 0x0d immediate byte.

## Helper D, shared tail, and convergence

- Helper D tail target: 0x7ccc6a, decoded as call 0x7ccf44; add esp,0x10; jmp 0x7ccf18.
- The object-field diagnostic family uses 0xa0 at 0x7ccecb, 0xa8 at 0x7ccc8b, 0x9c at 0x7ccf0a and 0x98 at 0x7ccf02; it shares global state 0xb78bb0 and the cdecl epilogue 0x7ccf18. H1 is accepted only for that separate family.
- The literal sites named in the question do not join that family: 0x7cbea8 calls 0x7cbeca, and 0x7cbecb resynchronizes to the same call at 0x7cbeca; its target 0x7cda56 contains call dword ptr [0x7e11ec] (not_resolved).
- Final winner: H2. One sentence: Helper D at 0x7cced3 converges with the separate object-field diagnostic family on global 0xb78bb0 and cdecl epilogue 0x7ccf18, but the literal sites 0x7cbea8 and 0x7cbecb resolve to 0x7cbeca -> 0x7cda56 with an indirect IAT call and therefore do not converge on that emitter.
- Distinguishing sentence: Literal 0x7cbea8 decodes as call 0x7cbeca and literal 0x7cbecb is an unaligned byte inside that same call, whose target 0x7cda56 uses call dword ptr [0x7e11ec], so neither literal site converges on helper D tail 0x7ccc6a or shared epilogue 0x7ccf18.

## Xrefs from one bounded .text sweep

- 0x7ccc6a: 8 direct branch xrefs, 3 below and 5 above; includes 0x7cceeb (helper D) and 0x7ccd0b.
- 0x7ccf18: 3 direct jump xrefs, all below.
- 0x7cbed3: 4 direct call xrefs, including 0x7cbe8b and 0x7cbe9c.
- 0x7cbeca: 2 direct call xrefs, including literal 0x7cbea8.
- 0x7cda56: 71 direct call xrefs, 20 below and 51 above.

## Invariants

All invariants PASS: True.
