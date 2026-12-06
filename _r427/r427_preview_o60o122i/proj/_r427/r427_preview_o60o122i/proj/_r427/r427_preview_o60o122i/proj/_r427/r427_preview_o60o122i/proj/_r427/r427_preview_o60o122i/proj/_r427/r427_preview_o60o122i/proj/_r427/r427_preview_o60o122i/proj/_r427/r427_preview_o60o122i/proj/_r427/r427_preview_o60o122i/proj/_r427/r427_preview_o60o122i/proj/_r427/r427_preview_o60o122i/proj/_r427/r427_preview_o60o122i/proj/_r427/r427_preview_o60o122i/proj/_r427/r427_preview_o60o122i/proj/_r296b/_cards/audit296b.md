# Audit Card · R296b · cross-family readonly verification

You are a read-only cross-family auditor. Do NOT modify any file. Do NOT launch gamemd.exe or any dynamic/GUI tool. Do NOT disassemble the whole .text with detail=True. Your job is to independently verify claims from two executor cards using the on-disk artifacts and a single recompute script.

## Artifacts to audit
- _r296b/cardA/{evidence.py,result.txt,SUMMARY_A.md}
- _r296b/cardB/{evidence.py,result.txt,SUMMARY_B.md}
- _r296b/lead/lead_recompute.py and lead_recompute.txt (lead's independent recompute, 60/60 PASS)

## Claims to verify
1. Card A result: three compare sites 0x7c9473/0x7d0f9a/0x7d339b compare esi/esi/ebx against [0x87c584], with first conditional jumps ja 0x7c949d/0x7d0fe4/0x7d33c0.
2. Card A verdict H1: the nearest register-defining instructions within a 64-row window are 0x7c946f mov esi,[esp+8], 0x7d0f60 mov esi,[ebp+0xc], 0x7d3383 mov ebx,esi, so the compared values come from distinct expressions.
3. Card B result: 0x7cfb03 is mov dword ptr [0xb78b90], eax; within a 24-row window there are 7 writes to eax; nearest call is 0x7cfad6 to 0x7ca090.
4. Card B verdict H2: multiple source-register writes exist, so the stored value cannot be attributed to a single source expression. Note card B's own summary adds a control-flow nuance: the direct-jump path from 0x7cfafe may bypass the 0x7cfb00 reload. You should check whether this nuance undermines the H2 verdict under a strict "direct source" reading.
5. Lead recompute: 60/60 checks PASS, TSV sha 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, PE sha 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, no backticks/CR in artifacts.

## Method (one pass, one command)
Write ONE Python script at _r296b/audit/audit_r296b.py that:
- streams the TSV once (with sha and row count),
- re-derives the three A compare rows, first jcc rows, and nearest definers with a 64-row rolling window,
- re-derives the B target row and 24-row window with all eax writes and nearest call,
- reads the PE section table with bounded seeks for the 16-byte windows at 0x7c9473/0x7d0f9a/0x7d339b/0x7cfb03/0x7cfb04,
- checks the two summaries and lead_recompute.txt for the stated verdicts and PASS counts,
- checks all artifacts for zero CR bytes and zero backticks,
- writes a deterministic transcript to _r296b/audit/audit_out.txt with PASS/FAIL per claim and a final verdict for each of the two cards (AGREE or DISAGREE with reasons).

Do not iterate address by address. Run the script once and finish. Output a concise final message with your audit verdicts. Requested budget: 50 turns.
