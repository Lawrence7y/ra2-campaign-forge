# R328 Static Main Attack Evidence

Round R328, date 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit.

## Questions and verdicts

Q1: do the two loop families with bounded record-array writes obtain their decoded base and bounds from the same origin before the writes? Final verdict H1. Family one loads 0x87cb98 at 0x7d4b0f and 0x87cb9c at 0x7d4b15, adds them at 0x7d4b1a, computes the 12-byte offset at 0x7d4b20, 0x7d4b23 and 0x7d4b29, and writes at 0x7d4b2c. Its loop-tail reloads are 0x7d4b31 and 0x7d4b37 with the bound add at 0x7d4b3e and the write at 0x7d4b46. Family two loads the same globals at 0x7d5952 and 0x7d5958, adds them at 0x7d595e, computes the 12-byte offset at 0x7d5965, 0x7d5968 and 0x7d596e, and writes at 0x7d5971. Its loop-tail reloads are 0x7d5976 and 0x7d597c with the bound add at 0x7d5983. All these rows lie in the two prior strict owner windows 0x7d4a10..0x7d4b91 and 0x7d58f0..0x7d5a2d. The two loop-tail reloads of family two are after the 0x7d5971 write in decoded linear order and before the next bound add; they are not claimed to be before that write.

Q2: what is the first decoded use that consumes the count value loaded at 0x7d48de, 0x7d4b96 and 0x7d5a32? Final verdict H1. Each first use is a 12-byte stride computation in the same ret-bounded owner window and before any ret, call or ecx redefinition. The rows are 0x7d48ea lea ecx,[ecx+ecx*2] then 0x7d48ed lea ecx,[edx+ecx*4], 0x7d4ba9 lea edi,[ecx+ecx*2] then 0x7d4bac lea edi,[edx+edi*4], and 0x7d5a44 lea edi,[ecx+ecx*2] then 0x7d5a47 lea edi,[edx+edi*4]. Conditional branches 0x7d4ba7 and 0x7d5a42 exist immediately before the last two first uses, but neither touches ecx and the linear decoded next row is the first-use lea. This is a decoded static dataflow statement, not a runtime branch outcome.

## Executor and auditor cards

Task 2056 executor card r328_a_record_base_origin, magpie-anthropic work/cn:hy4flash-free, 80 requested turns: succeeded, 33 framework turns, 8.62 minutes, OVERTIME noted against the 8-minute minimum. Delivered _r328/a/evidence.py, result.txt and SUMMARY_A.md with Q1 H1. Task 2057 executor card r328_b_count_consumers, same model, 80 requested turns: succeeded, 15 framework turns, 2.55 minutes, no OVERTIME. Delivered _r328/b/evidence.py, result.txt and SUMMARY_B.md with Q2 H1. Task 2058 auditor card r328_audit, same model, 80 requested turns: succeeded, 17 framework turns, 4.22 minutes, no OVERTIME. Delivered _r328/audit/AUDIT.md and evidence.py. The auditor initially reported that executor A deliverables were absent; at final readback those files existed with zero CR and zero backticks. Its substantive independent findings agree with Q1 H1 and Q2 H1. Final audit tally was AGREE 2, DISAGREE 0, UNSUPPORTED 2 because A1 and A2 were marked unsupported against executor A.

## Lead rule-D recomputation

Lead script _r328/lead/ruleD_recompute_r328.py streamed the TSV once, parsed bounded PE headers, verified file hashes and row count, checked all 34 exact instruction rows with bytes and operands, verified uniqueness and fake-address absence, recomputed prior owner windows, checked the decoded order of global loads, bound adds and writes, recomputed the first ecx source use after each count read, checked three PE dwords, verified six exact audit lines and checked output hygiene. Positive run: 85/85 PASS, exit 0, _r328/lead/ruleD_positive.out. Negative control altered the corpus-hash and audit-hygiene assertions: 83/85 PASS, exit 1, _r328/lead/ruleD_negative.out, with exactly the two intended failures printed as NEGATIVE_CONTROL flipped lines.

Audit tally was independently rechecked from the final AUDIT.md text, not taken from the auditor summary. The auditor is not treated as accepting executor A external correctness because A1 and A2 were UNSUPPORTED; the lead script supplies the independent rule-D recomputation for Q1.

## Artifact hashes

- _r328/a/evidence.py sha256 ae5f7bf38691892ba413bb618d8ac057753857638511f371960f4c7c917dec91 bytes 15779 lines 372 CR 0 backticks 0
- _r328/a/result.txt sha256 ab5275981b65a2ed5706b405985355acc3cf8114054cc7362c03d3e197def2eb bytes 22964 lines 237 CR 0 backticks 0
- _r328/a/SUMMARY_A.md sha256 e4206cb189a9efe683bbcbe83eca786edd0b86f25670982fb14ffa5e4ffe064a bytes 2379 lines 34 CR 0 backticks 0
- _r328/b/evidence.py sha256 8bd281c04617d43b19e6daf0c6915488fdcc04983fb57f24747f31d579b48fea bytes 11667 lines 235 CR 0 backticks 0
- _r328/b/result.txt sha256 33becbe996747c80e70d7001c92f59de34e64a48c9739268f1daa79013412269 bytes 12888 lines 147 CR 0 backticks 0
- _r328/b/SUMMARY_B.md sha256 9840a7f54a893fc0b3a6351efc1ac2a8776d517ed4daf23eb95361b2bb51d2fb bytes 3324 lines 44 CR 0 backticks 0
- _r328/audit/AUDIT.md sha256 1b3dbbc745a82b02f1c72996e34f4e55c6afb4828fc70a54b15ec52578f84ab5 bytes 13035 lines 220 CR 0 backticks 0
- _r328/audit/evidence.py sha256 f9dc7ca147ff0e8437e5ecdd9851a59f03eec77142d68efa9ecc36426a950f20 bytes 13337 lines 286 CR 0 backticks 0
- _r328/lead/ruleD_recompute_r328.py sha256 fb29dbd5438f286f68fc3f66891c6b457e285d24184ec320132c520f4df9e6b7 bytes 8246 lines 191 CR 0 backticks 1
- _r328/lead/ruleD_positive.out sha256 19f6d3f5b55b774a462ba20b37602a8ff426b2714f8af9796ebce07e3c01a992 bytes 2167 lines 87 CR 0 backticks 0
- _r328/lead/ruleD_negative.out sha256 76e48f0901ebafa78f592e759739e77a3cd115fd458753aaa9a2c4c9a379a618 bytes 2251 lines 89 CR 0 backticks 0

## Scope limits

Static byte-level and decoded-dataflow evidence only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit. F23 and F35 remain unraised. No orphan forensic process remained at closeout.
