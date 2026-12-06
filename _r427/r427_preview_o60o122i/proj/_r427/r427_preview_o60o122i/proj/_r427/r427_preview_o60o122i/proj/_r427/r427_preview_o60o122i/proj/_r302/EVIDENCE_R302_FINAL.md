# R302 Static Main Attack: INotice vptr installers and RTTI COL installation

## Question and discriminating observation

Question: are the six INotice-family vptr stores at 0x00410174, 0x0041017B, 0x004101C2, 0x004101C9, 0x005BE9BD and 0x006CFE3C object initializers that install matching RTTI COL pointers, or are they vptr-only stores?

Discriminating observation: if any ret-bounded body containing one of these immediate vptr stores also writes a COL immediate from {0x007FAFC0, 0x007FB160, 0x00804F10, 0x00808180}, H1 holds; if the entire decoded TSV contains zero operand mentions, immediate stores and rel32 edges for all four COLs, H2 holds.

## Inputs and hashes (lead recomputed)

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- TSV decoded rows 1392706

All four hashes/counts PASS in _r302/lead_recompute_stream.txt and in both executor summaries.

## Six vptr store rows (all PE-verified by audit and lead)

| VA | TSV line | bytes | operands | imm |
|---|---:|---|---|---|
| 0x00410174 | 24331 | c74008bc1f7e00 | dword ptr [eax + 8], 0x7e1fbc | 0x7E1FBC |
| 0x0041017B | 24332 | c7400cb41f7e00 | dword ptr [eax + 0xc], 0x7e1fb4 | 0x7E1FB4 |
| 0x004101C2 | 24355 | c74008bc1f7e00 | dword ptr [eax + 8], 0x7e1fbc | 0x7E1FBC |
| 0x004101C9 | 24356 | c7400cb41f7e00 | dword ptr [eax + 0xc], 0x7e1fb4 | 0x7E1FB4 |
| 0x005BE9BD | 626049 | c78618550000bc1f7e00 | dword ptr [esi + 0x5518], 0x7e1fbc | 0x7E1FBC |
| 0x006CFE3C | 1009651 | c707bc1f7e00 | dword ptr [edi], 0x7e1fbc | 0x7E1FBC |

Each address has exactly one exact-row hit. Plus-one controls and fake-COL controls are zero.

## Ret-bounded bodies and ret forms

| Entry | End | insns | bytes | last bytes | ret form |
|---|---|---:|---:|---|---|
| 0x00410174 | 0x004101B6 | 14 | 67 | c3 | ret |
| 0x0041017B | 0x004101B6 | 13 | 60 | c3 | ret |
| 0x004101C2 | 0x004101EB | 7 | 44 | c20400 | ret 4 |
| 0x004101C9 | 0x004101EB | 6 | 37 | c20400 | ret 4 |
| 0x005BE9B4 | 0x005BE9DA | 10 | 41 | c20400 | ret 4 |
| 0x006CFE26 | 0x006CFF01 | 65 | 222 | 83c002 (add eax,2) | no ret within 64-insn/256-byte cap |

No audit correction was needed: Card A SUMMARY_A.md already labels 0x004101C2, 0x004101C9 and 0x005BE9BD as ret imm16 4; final audit #1671 reports BODIES_ALL_MATCH_CARD_A True with zero numeric discrepancies. Lead rule-D boundary verification independently confirms last bytes c3, c20400, c20400 for the three endpoints: _r302/lead_ruleD_bounds.txt, 10/10 PASS. An intermediate draft briefly showed different ret-form text, but it was superseded by the final audit artifact before the wait returned.

## COL census

| COL VA | operand mentions | immediate stores | rel32 edges | plus1 mentions |
|---|---:|---:|---:|---:|
| 0x007FAFC0 | 0 | 0 | 0 | 0 |
| 0x007FB160 | 0 | 0 | 0 | 0 |
| 0x00804F10 | 0 | 0 | 0 | 0 |
| 0x00808180 | 0 | 0 | 0 | 0 |

Lead recompute _r302/lead_recompute_stream.txt: 6/6 store rows PASS, 4/4 COL zero-hit controls PASS, CR=0, backticks=0. Card B independently reports the same zero counts with a fake COL control at 0x007FAFC4 also zero.

## RTTI layout confirmation (Card B)

Symbols resolve COL 0x007FAFC0 to INoticeSink (TD 0x00816B50, vtable 0x007E1FBC), 0x007FB160 to INoticeSource (TD 0x008177E8, vtable 0x007E1FB4), 0x00804F10 to LoadProgressMgr (TD 0x00829898, vtable 0x007ECF64, base INoticeSink), and 0x00808180 to ProgressScreenClass (TD 0x00836E90, vtable 0x007F0064, base INoticeSource). PE bounded reads show each COL+12 dword equals its TD, while COL-4 is a distinct back-pointer and not a TD. This is consistent with R301 class identity results.

## Verdict

H2: none of the six vptr-store bodies installs a matching COL immediate, and no code body in the decoded TSV writes any of the four COLs. The vptr installations are static vptr-only writes; no constructor/destructor identity, object lifetime, or runtime dispatch claim is made.

## Agent accounting

- Free executor #1669 (work/cn:hy4flash-free, 80 requested, 52 actual turns, 408 s, succeeded): card A store rows, bodies, E8/E9 edge census, SUMMARY_A.md and result.txt.
- Free executor #1670 (work/cn:hy4flash-free, 80 requested, 23 actual turns, 274 s, succeeded): card B COL census, RTTI symbol/PE layout, SUMMARY_B.md and result.txt.
- Free auditor #1671 (work/cn:hy4flash-free, 80 requested, 46 actual turns, 922 s, OVERTIME 15.37 min vs 8 min budget, succeeded): delivered _r302/audit/AUDIT_SUMMARY.md, _r302/audit/result.txt and _r302/audit/recompute.py with overall verdict CONFIRMED and zero numeric discrepancies. Its final result.txt has OVERALL PASS and BODIES_ALL_MATCH_CARD_A True; the intermediate draft that appeared to flag a ret-form defect was superseded by the final artifact. Lead rule-D recomputed the final self-hash: prefix bytes 0..9575 sha256 c36903a4cf1e601fbf5f18dcef049f86a5e978e1934b2b3d10d9935e39223592, MATCH. No OVERTIME for #1669 or #1670.

## Scope and safety

No gamemd.exe execution, no dynamic sampling, no whole-text detail disassembly, no gate or FACT_INDEX changes. Background wait commands were non-destructive polls only; no orphan disassembly process remains.
