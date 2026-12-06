# S443-R443-A SUMMARY_A

- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` = expected, match=True
- **Boundary correction**: card-assumed 0x7D02B0 is NOT the slot-reading function entry; 0x7D02B0..0x7D02BD is the tail of the preceding function (`leave;ret` at 0x7D02BC/BD). True entry = **0x7D02BE** (`mov eax,[0xB78B90]`), ret 0x7D038E, next byte 0x55 (`push ebp`) at 0x7D038F.
- Anchors: all 5 R442 byte anchors confirmed.
- EAX/ECX definition: at true entry EAX is loaded from global slot `[0xB78B90]` (`a1`), ECX from `[0xB78B88]` (`8b0d`); no `mov eax,[esp+8]`, no `mov ecx,[esp+4]`, no `push ebp/mov ebp,esp`, no ecx-this in the slot-reading function.
- 0x7D030B base: EAX = 2nd-level `[first+0x10]` from 0x7D0308; ECX = `[0xB78B88]` from 0x7D0302; index arithmetic `eax+ecx*4+0xc4`.
- **Verdict object source = H1** (global-slot-derived base), with caveat: the dword stored in 0xB78B90 is used as a base pointer; this is a static use observation, not a runtime object-identity/type claim.
- 0xB78B8C refs (literal VAs): 0x7CF7AD (write `a3` at 0x7CF7AC), 0x7CFAFA (write `890d` at 0x7CFAF8), 0x7CFB64 (read `a1` at 0x7CFB63), 0x7CFC0A (write `891d` at 0x7CFC08).
- **Verdict 0xB78B8C = H2** independent slot relative to the 0x7D02BE chain (different bounded functions, no shared EAX/ECX arithmetic chain). Note: 0x7CFAF8 shares a function with 90/88 writes but via distinct operands.
- Positive controls: both HIT. Negative literal 0xB78B8E: 0 hits.
- Rounds: OVERTIME_PLACEHOLDER (fill by lead).
- No runtime inference; no symbol/class-name guessing; only the 4 allowed output files touched.
