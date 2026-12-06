# R301 HY4 audit: shared slot and derived hoist evidence

Role: audit. Family: hy4. Model: work/cn:hy4flash-free. Provider: magpie-anthropic.
Scope: read-only verification of the two R301 result artifacts under `_r301/cardA/` and `_r301/cardB/`.
No execution card script was run or rewritten. `gamemd.exe` was not started. No gate, invariant, R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD or BOARD_ARCHIVE file was touched. This is the only file produced by this audit.

Verification method: one Python command, streaming TSV pass, bounded PE reads, no whole-text detail disassembly, no dynamic claim.

## Check 1 — hashes and row count: PASS

| Artifact | Declared sha256 | Observed sha256 | Result |
|---|---|---|---|
| `ra2bench/gamemd.exe` | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` | same | PASS |
| `out/reverse/symbols.json` | `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688` | same | PASS |
| `_r281_lead/insn.tsv` | `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e` | same | PASS |

TSV rows: 1,392,706 (expected 1,392,706) — PASS. PE: ImageBase 0x00400000, 5 sections (`.text` RVA 0x1000/raw 0x1000, `.rdata` RVA 0x3E1000/raw 0x3E1000).

## Check 2 — INoticeSink / INoticeSource shared slot0: PASS

PE bytes (16 bytes at each vtable, `.rdata`, file offsets 0x3E1FBC / 0x3E1FB4):

| VA | Slot0 dword | vtable-4 dword (COL) | symbols.json vfunc | symbols.json col_va |
|---|---|---|---|---|
| `0x007E1FBC` (INoticeSink) | `0x004C9150` | `0x007FAFC0` | `004C9150` | `007FAFC0` |
| `0x007E1FB4` (INoticeSource) | `0x004C9150` | `0x007FB160` | `004C9150` | `007FB160` |

symbols.json records:

- INoticeSink: kind V, TD `00816B50`, COL `007FAFC0`, vtable `007E1FBC`, vfunc_count 1, vfuncs `["004C9150"]`, bases `[INoticeSink]`.
- INoticeSource: kind V, TD `008177E8`, COL `007FB160`, vtable `007E1FB4`, vfunc_count 1, vfuncs `["004C9150"]`, bases `[INoticeSource]`.

slot0 identical (`0x004C9150`) at both vtables; TD, COL and vtable VA are all distinct. PASS.

## Check 3 — LoadProgressMgr / ProgressScreenClass derived slot0 and own COL: PASS

PE bytes (16 bytes at each vtable, `.rdata`, file offsets 0x3ECF64 / 0x3F0064):

| VA | Slot0 dword | vtable-4 dword (COL) | symbols.json vfunc | symbols.json col_va |
|---|---|---|---|---|
| `0x007ECF64` (LoadProgressMgr) | `0x00554400` | `0x00804F10` | `00554400` | `00804F10` |
| `0x007F0064` (ProgressScreenClass) | `0x00643E80` | `0x00808180` | `00643E80` | `00808180` |

Each vtable-4 dword equals that class's own COL in symbols.json, not the base interface COL (`0x007FAFC0` / `0x007FB160`). Slot0 equals the symbols vfunc and differs between the two derived classes. PASS.

## Check 4 — body bytes from TSV: PASS

Bodies extracted by streaming the TSV from the entry address through the first `ret`/`retn` row, cross-checked against PE bytes:

| Entry | Instructions | Bytes | Raw body | sha256 | PE match |
|---|---|---|---|---|---|
| `0x004C9150` | 2 | 3 | `33c0c3` | `4bc724f3...7f755e` | PASS |
| `0x00554400` | 14 | 40 | `8bc1817c2404ae110000751c8b40608b0d0c73880085c0740a8b116a016a0050ff5204b001c20800` | `7142eb48...c9b99a` | PASS |
| `0x00643E80` | 3 | 10 | `8b442404894104c20400` | `01caaa22...c7585` | PASS |

`0x4C9150` body raw bytes are `33C0C3` (`xor eax,eax` ; `ret`), followed by `0x90` padding in PE. `0x554400` ends in `ret` (opcode `C3`), `0x643E80` ends in `ret 8` (`C20400`). All instruction counts and byte lengths match the summaries. PASS.

## Check 5 — result.txt format and self-declared hash: PASS

| File | Bytes | CR | Backticks | Declared hash | Recomputed hash over declared prefix | Result |
|---|---|---|---|---|---|---|
| `_r301/cardA/result.txt` | 5395 | 0 | 0 | `50ec278b07e7dcd6fb2445956e4a15697be879045de04c4c833089adb198fb4a` | same (prefix = 5012 bytes before the `FINAL_SHA256_OF_ALL_PRECEDING_BYTES ` marker) | PASS |
| `_r301/cardB/result.txt` | 11031 | 0 | 0 | `8cd9b936ae40ed843a13536dd644f5bb27e897eda71c887113df47140ba289d0` | same (prefix = 10902 bytes before the `=== FINAL RESULT SHA256 (all preceding bytes) ===` marker) | PASS |

Both files are LF-only, zero CR, zero backticks. Both self-declared hashes verify over their declared prefixes. PASS.

## Check 6 — contradictions with PE bytes or symbols.json

- The Card A summary phrase "two vtables are 0x40 apart" (and any equivalent claim): **FAIL**. Observed: `0x007E1FBC - 0x007E1FB4 = 0x8` (8 bytes), not `0x40`. This is the only numeric contradiction found in the audited summaries.
- All other reported numbers that touch PE bytes or symbols.json are consistent: slot0 values, COL values, TD values, vtable VAs, vfunc counts, vfunc arrays, body instruction counts/byte lengths/raw bytes/hashes, input sha256 values, and TSV row count.
- Note on Card A Section 6: the literal "not COL-like pointers" assertion for `0x7E1FB0`/`0x7E1FB8` is rejected by Card A itself as an ABI contradiction; the PE bytes are `60b17f00` (`0x007FB160`) and `c0af7f00` (`0x007FAFC0`), which are exactly the COL pointers. This self-reported FAIL is correct and not an unreported contradiction.
- Note on derived classes: PE slot0 for LoadProgressMgr (`0x00554400`) and ProgressScreenClass (`0x00643E80`) does not equal the shared interface slot0 (`0x004C9150`), and each vtable-4 is its own COL. This supports Card B's H2 and contradicts neither PE bytes nor symbols.json.

## Overall verdict

Checks 1–5: PASS. Check 6: one FAIL — the Card A `0x40` vtable separation phrase is contradicted by PE bytes and symbols.json (actual separation `0x8`). No other contradiction found. No dynamic claim made.
