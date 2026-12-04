# R317 Card B Summary

Verdict: H2.

Scope: static-only. gamemd.exe was not launched. The TSV was scanned in one streaming pass, with bounded PE hashing, section-header reads, and whole-file LE32 pattern matching with per-hit capstone validation.

Corpus integrity: all three anchors matched their expected SHA256 values. The TSV contained 1392706 physical rows. PE image base was 0x400000 and SizeOfImage was measured from the PE header.

Decoded bodies:

- 0x7d06be: 13 rows, byte span 0x24. It reads global 0xb782c8, writes the caller argument to 0xb782c8 at 0x7d06d2, then returns the previous value.
- 0x7d1063: 11 rows, byte span 0x1a. It begins with a direct call to 0x7d06e8 at 0x7d1063, tests the result, then branches out of the strict body.
- 0x7d33df: 15 rows, byte span 0x1e. It begins with a direct call to 0x7d06e8 at 0x7d33df, tests the result, then branches out of the strict body.
- 0x7d06e8: 11 rows, byte span 0x18. It loads the callback pointer from 0xb782c8 and invokes it indirectly with call eax at 0x7d06f5.

Direct xrefs by E8/E9:

- 0x7d06be: 0
- 0x7d1063: 0
- 0x7d33df: 0
- 0x7d06e8: 3, from 0x7c9461, 0x7d1063 and 0x7d33df

Raw LE32 dword hits across the whole PE were zero for all four addresses. Therefore there are zero observed raw operand references materializing any of these four code addresses.

Global census in the strict bodies of 0x7d1063 and 0x7d33df was zero: neither strict body directly references a global operand. Their gate is immediately before each call site, in the surrounding decoded stream: 0x7d1059 tests dword ptr [0xb782c4] against zero, and 0x7d33d5 performs the same test. Exact-token census found 3 hits for 0xb782c4 and 4 hits for 0xb782c8. The 0xb782c8 hits are read at 0x7d06ca, write at 0x7d06d2, read at 0x7d06e2, and read at 0x7d06e8. Fake globals 0xb782c5 and 0xb782c9 had zero hits.

Controls:

- POS-B1 passed: direct call 0x7c9461 to 0x7d06e8 is present.
- POS-B2 passed: 0xb782c8 hit count was 4, meeting the threshold of at least 4.
- NEG-B1 passed: fake global addresses 0xb782c5 and 0xb782c9 had zero hits.
- NEG-B2 passed: direct E8/E9 xrefs to 0x7d06be were zero.
- Additional negative control: raw LE32 operand references to 0x7d06be were zero.

Conclusion: H2 is supported. In the decoded stream, 0x7d06be has no direct caller and no materialized code-pointer reference. It writes the callback slot at 0xb782c8 but has no observed static reachability route. The addresses 0x7d1063 and 0x7d33df are not installer wrappers: both are direct call sites into the thunk 0x7d06e8, gated immediately before their call sites by global 0xb782c4, and the thunk consumes the callback slot through 0xb782c8.

Turns: requested 80; actual 13 tool rounds including corpus probing, script authoring, two evidence runs, artifact write, and final validation.
