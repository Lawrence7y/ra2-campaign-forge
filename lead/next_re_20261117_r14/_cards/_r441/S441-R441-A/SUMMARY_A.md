# R441 Card A Summary

## Artifacts
- Script: _r441/S441-R441-A/evidence.py
- Full report: _r441/S441-R441-A/result.txt
- Script sha256: 05c604720c9c20ad3558ff20e3e794bc51994d61795d4888b46750f3a44d1b88
- Report sha256: 07f192d9a275e4efaaaca3e7a84fb59f141015ee5ab4f69c65adcadc3ef09405
- Output hygiene: LF-only, zero CR bytes, zero backtick bytes in both script and report.

## Identity / controls
- EXE size 4825360, sha256 matches expected: PASS.
- Controls: total 4, PASS 4, FAIL 0.
  - POS1 E8 bytes at 0x7C9406 = e8dd630000: PASS.
  - POS2 entry16 = 558bec83ec148b550c8b4d0853568b41: PASS.
  - NEG1 fake target 0x7CF7E9 has zero E8 call sites: PASS.
  - NEG2 disasm at 0x7CF7E9 does not reproduce entry bytes: PASS.
- Direct E8 sites to 0x7CF7E8: 3 total; first ten VAs: 0x7C9406, 0x7D0FD8, 0x7D101C.
- Direct E8 sites to fake 0x7CF7E9: 0.

## Address correction (reported, not silently fixed)
- Card literal 0x7CB12 / 0x7CAF0 / 0x7CB30 are below ImageBase 0x400000 and unmapped in gamemd.exe.
- The actual first ret of 0x7CF7E8, found by bounded 0x400-byte linear disassembly from entry, is 0x7CFB12 (c3), at instruction index 264.
- Corrected tail window reported as 0x7CFAF0..0x7CFB30; literal window recorded as UNMAPPED.

## Argument source at call site
- 0x7C9404 push esi (56), 0x7C9405 push eax (50), 0x7C9406 e8dd630000 -> 0x7CF7E8.
- ESI was loaded at 0x7C93E9 (mov esi, [esp+8]); EAX came from call 0x7CF7BD and was tested at 0x7C93FF.
- Callee reads [ebp+8] repeatedly: 0x7CF7F1, 0x7CF867, 0x7CF88C, 0x7CF925, 0x7CF94A, 0x7CF9C1, 0x7CF9E7, 0x7CFADB, 0x7CFB00.

## Verdict
H1 (persistent-object state update). The argument at [ebp+8] is a caller-supplied pointer-derived value (ESI), not a transient constant. At 0x7CFB00 the callee re-reads [ebp+8] into EAX and at 0x7CFB03 stores EAX to global 0xB78B90 before restoring registers (0x7CFB0E..0x7CFB11) and returning at 0x7CFB12. This is an object-state write through the argument, not a one-shot pop-and-return. Tail window memory reads: 5; writes: 4. No runtime values, object identities, or function names are inferred.
