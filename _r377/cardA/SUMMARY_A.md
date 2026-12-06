# S377 R377 Card A - SUMMARY (executor, hy4 / work/cn:hy4flash-free)

## Verdict: H2 (callback / function-pointer table walker)

Arms at 0x7cbe81/0x7cbe92 call 0x7cbed3, whose decoded path is push esi; mov esi,[esp+8]; cmp esi,[esp+0xc]; jae 0x7cbeeb; mov eax,[esi]; test eax,eax; je 0x7cbee6; call eax; add esi,4; jmp 0x7cbed8; pop esi; ret - a dword-array callback walker consuming [arg+0x18]..[arg+0xc] - and the pushed ranges 0x815dc0..0x815dd0 and 0x815dd4..0x815ddc are .data dword arrays beginning with 0x00000000 followed by values such as 0x7cb3e5/0x7d5791/0x7de12f and 0x7d9fbd that fall in .text, whereas the H1 byte control occurs at 0x7ccb9d in a different helper and the asserted ASCII prefixes do not occur at the four pushed addresses.

## Key evidence
- File sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (matches target).
- Arms: `0x7cbe81` pushes `0x815dd0,0x815dc0`; `0x7cbe92` pushes `0x815ddc,0x815dd4`; both call `0x7cbed3`.
- `.data` arrays `[0x815dc0,0x815dd0)` and `[0x815dd4,0x815ddc)` start with `00000000`, then `0x7cb3e5/0x7d5791/0x7de12f` and `0x7d9fbd` (.text instruction starts).
- Helper `0x7cbed3`: `push esi; mov esi,[esp+8]; cmp esi,[esp+0xc]; jae 0x7cbeeb; mov eax,[esi]; test eax,eax; je 0x7cbee6; call eax; add esi,4; jmp 0x7cbed8; pop esi; ret`. Tail jump `0x7cbee9 -> 0x7cbed8` is a backward loop branch, not a log/formatter tail-call.
- Direct callers of `0x7cbed3`: `` (card claim of only two sites is false).
- Globals `0xb78bac`/`0xb78bb0` lie in the uninitialized `.data` tail beyond `SizeOfRawData=0x6c000`, so the raw image has no dwords for them. The card-cited H1 bytes `ff7514a1ac8bb700a3b08bb700` are at `0x7ccb9d` in a *different* helper that does write `0xb78bb0 <- [0xb78bac]` and tail-jumps to `0x7ccc6a`; the arms do not call it.
- ASCII controls fail: `0x815dc0` begins `00000000e5b37c00...`, `0x815dd4` begins `00000000bd9f7d00...`; `ir Sellin` has 0 raw occurrences.
- Positive controls: PASS; PASS; FAIL (expected FAIL, explained); plus sha256, image base, section layout, mapping, inequality.
- Negative controls: mid_instruction_0x7cbe82=PASS, unmapped_0xdeadbeef=PASS, fabricated_symbol_zero_hits=PASS, bytes_0x815dc0_ne_bytes_0x7cbed3=PASS
- Invariants: 21/22 PASS.
- Actual harness turn count: 31 (Bash tool calls in this session).
- Artifacts: `_r377/cardA/result.json`, `_r377/cardA/evidence.txt`, `_r377/cardA/SUMMARY_A.md`.
