# S368 R368 Card A Summary

## Verdict

H1: alternative argument encodings of one shared helper ABI.

The three card coordinates are real direct calls to helper 0x7c978a and exactly match the three R367 inconclusive sites. Each has one concrete dword pushed immediately before the helper call: 0x77b8c0 at 0x77b8a8, 0x77c9c0 at 0x77c9a2, and 0x77ced0 at 0x77ceb2. The helper entry reads its first argument from [esp+4]. Those three values are not among the 24 strict thunk start VAs or their 24 global bases, which is why R367 classed the sites inconclusive, but the direct push-immediate encoding satisfies the same call-argument ABI as the 16 strict sequences. The three enclosing boundaries are distinct call sites, not three prologues of one function. H2 is rejected because thunk-list membership is not a necessary condition of the ABI. H3 is rejected because the bytes and helper stack access distinguish the protocol.

## Exact ends of numbers

- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; card hash match: yes.
- symbols.json sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688; card hash match: yes.
- Prior helper JSON actual sha256: 9f1cf6a2f79175bf6c726777b7a8fada44b6d0def5a399211aa6cc8f744cdb31; card value length: 45; card value: 9f1cf6a2f79175bf6c0def5a399211aa6cc8f744cdb31; card match: no; common prefix: 18 hex chars.
- Image base: 0x400000; helper entry: 0x7c978a; helper first 4 bytes: ff742404.
- Section table: .text VA 0x401000 to 0x7e0f38d virtual and file-backed to 0x7e1000; .rdata VA 0x7e1000; .data VA 0x812000; .rsrc VA 0xb7a000; .detour VA 0xb93000.
- R367 prior artifact: 24 thunks, 24 distinct global bases, 16 strict sequences, 43 boundary records, 3 inconclusive sites.
- Helper stack offsets referenced in body: 0x4, 0x8, 0x10.
- Call site 0x77b8ad: boundary 0x77b8a0 to 0x77b8b4; previous ret 0x77b896; next ret 0x77b8b3; file offset of boundary 0x37b8a0; 20 dumped bytes, 4 decoded instructions; stack writes: 0x0 at 0x77b8a0, 0x77b8c0 at 0x77b8a8; thunk-list hits: 0; symbol vfunc/vtable resolution: none.
- Call site 0x77c9b6: boundary 0x77c9a0 to 0x77c9bd; previous ret 0x77c99d; next ret 0x77c9bc; file offset 0x37c9a0; 22 dumped bytes, 6 decoded instructions; stack write: 0x77c9c0 at 0x77c9a2; thunk-list hits: 0; symbol vfunc/vtable resolution: none.
- Call site 0x77cec6: boundary 0x77ceb0 to 0x77cecd; previous ret 0x77cead; next ret 0x77cecc; file offset 0x37ceb0; 22 dumped bytes, 6 decoded instructions; stack write: 0x77ced0 at 0x77ceb2; thunk-list hits: 0; symbol vfunc/vtable resolution: none.
- Positive controls: 3 of 3 card coordinates decode as call 0x7c978a; 2 strict sequences verified byte-exactly (0x7786f4, 0x77b8df).
- Fake controls: 0x77b8ae decodes as fcomp st(6) and is not a helper call; 0xa5dee355 matches no thunk start, no global base, and no symbol VA; S368_R368_A_FAKE_SYMBOL_NOT_PRESENT is absent from symbols.json.
- Counters: card coordinates 3; R367 inconclusive sites 3; total records 3; real helper calls 3; fake helper calls 0; stack writes 4; thunk-list hits 0; helper offset writes 0; symbol resolutions 0; decoded instructions 16; dumped bytes 72; positive controls 2; fake controls 3.
- Invariants: card equals prior inconclusive (true); card equals records (true); real calls equal three (true); fake call rejected (true); resolutions equal thunk hits (true); all files LF only, zero CR, zero backticks (true).
- Actual harness turns: 9 recorded in result.json; exact host-side turn count is not independently available to the artifact.

## Files

- evidence.py: single bounded evidence generator.
- evidence.txt: one-pass complete evidence output.
- result.json: structured result, counters, invariants, and per-site records.
- SUMMARY_A.md: this summary.
