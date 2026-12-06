# R329 Static Main Attack Evidence

Round R329, date 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit.

## Questions and verdicts

Q1: is the 12-byte stride count from 0x87cba4 compared against object field 0x50 as a capacity bound inside the three strict count-reader owner windows? Verdict H2. The owner of 0x7d48de is 0x7d482b..0x7d4974; it contains 0x7d48e4 mov edx, dword ptr [esi + 0x50], but edx feeds 0x7d48ed lea ecx, [edx + ecx*4], and the only compare of the count-derived register is 0x7d48f0 cmp eax, ecx, where eax is the loop cursor. The earlier 0x7d488d cmp dword ptr [esi + 0x50], edi lies before the count read and concerns sentinel 0x87cb20. The strict owners of 0x7d4b96 and 0x7d5a32 are 0x7d4b91..0x7d4bce and 0x7d5a2d..0x7d5a67; both have zero rows with 0x50 displacement. No count-versus-field-0x50 capacity compare exists in any of the three reader windows.

Q2: what are the decoded field 0x50 sources for the two bounded record-array writer families? Verdict H1. Family one loads 0x7d4b26 mov edx, dword ptr [esi + 0x50] and clears a record at 0x7d4b2c and dword ptr [edx + eax - 4], 0. Family two loads 0x7d596b mov edi, dword ptr [esi + 0x50] and clears a record at 0x7d5971 and dword ptr [ecx + edi - 4], 0. There are zero owner-window stores with destination [reg + 0x50]; the two loads are sources that propagate the shared object field into the record-array stores. The 12-byte index comes from globals 0x87cb98 and 0x87cb9c through the previously established stride chains.

## Executor and auditor cards

Task 2060 executor card r329_q1_capacity_cmp, magpie-anthropic work/cn:hy4flash-free, 80 requested turns: succeeded, harness-reported 19 framework turns, 3.03 minutes, no OVERTIME. Delivered _r329/a/evidence.py, result.txt and SUMMARY_A.md with Q1 H2.

Task 2061 executor card r329_q2_field50_writes, same model, 80 requested turns: succeeded, harness-reported 24 framework turns, 6.02 minutes, no OVERTIME. Delivered _r329/b/evidence.py, result.txt and SUMMARY_B.md with Q2 H1. The auditor noted that the B hypothesis wording named [ecx+0x50] while the exact decoded loads are [esi+0x50]; the core shared-object provenance claim is unchanged.

Task 2062 auditor card r329_audit, same model, 80 requested turns: succeeded, harness-reported 10 framework turns, 2.40 minutes, no OVERTIME. Delivered _r329/audit/evidence.py, result.txt and AUDIT.md. Auditor claimed AGREE 6, DISAGREE 0, UNSUPPORTED 0; lead independently recomputed all six named claims and the tally.

## Lead rule-D recomputation

Lead script _r329/lead/ruleD_recompute_r329.py streamed the decoded TSV once, checked corpus and PE hashes, 1392706 rows, zero parse failures, six positive exact rows, six absent fake addresses, three zero-hit negative tokens, strict ret owner windows, exact roles of 0x7d48e4, 0x7d48ed, 0x7d48f0, 0x7d4b26 and 0x7d596b, owner 0x50 row counts, absence of count-versus-field-0x50 compares and owner-window field-0x50 destination stores, all nine deliverable hygiene checks, both executor verdicts and all six audit claims. Positive run: 51/51 PASS, exit 0. Negative control with R329_NEG=1 intentionally flipped the corpus-hash assertion: 50/51 PASS, exit 0, with exactly the intended failure. Outputs are _r329/lead/ruleD_positive.out and _r329/lead/ruleD_negative.out.

## Artifact hashes

- _r329/a/evidence.py sha256 9e38a6f1ddbdf8ff0dea725d6a64cd85926dc3637aabfbc4e9e0296c6b16b5da bytes 15132 lines 363 CR 0 backticks 0
- _r329/a/result.txt sha256 3dab04919956007d140a5d21b9a34acac2d80f2891703c7b47509ceb119c051a bytes 13224 lines 315 CR 0 backticks 0
- _r329/a/SUMMARY_A.md sha256 1ded3716c6c29cef7edeb9267cb3ddfa15c58e4dd162aa967d87f9f86a00d6b7 bytes 4585 lines 74 CR 0 backticks 0
- _r329/b/evidence.py sha256 925e5e4c8c5a8a00d0a4d22cf32e6c6e1c009cdd0f2918a22f4d97ecefd4441c bytes 15844 lines 365 CR 0 backticks 0
- _r329/b/result.txt sha256 cb2e8e01bd19b75e95f1f258d3f965ceafa568729e4270819367568c4a4c8d2a bytes 24188 lines 275 CR 0 backticks 0
- _r329/b/SUMMARY_B.md sha256 ae31c728954de26cfcd7cb9025a7c23c8db17c3cf47a6007505fed0be743df57 bytes 3693 lines 37 CR 0 backticks 0
- _r329/audit/evidence.py, result.txt and AUDIT.md: verified present, LF only, zero backticks, hashes printed by the lead recomputation script.
- _r329/lead/ruleD_recompute_r329.py: sha256 and hygiene output printed by the lead recomputation script; positive 51/51, negative 50/51.

## Scope limits

Static byte-level and decoded-dataflow evidence only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit. F23 and F35 remain unraised. No orphan forensic process remained at closeout.
