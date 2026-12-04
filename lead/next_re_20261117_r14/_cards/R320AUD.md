# R320 Cross-family audit: setter address materialization and allocator call direction

Task ID: R320AUD
Role: auditor
Requested rounds: 80 (deliver as soon as reproducible evidence is obtained)

Independently verify or refute these executor claims against /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe. Do not trust executor scripts or JSON; write your own single-command evidence script in /home/t628/projects/ra2-campaign-forge/_r320/audit/ with positive and negative controls, using raw byte scans for tokens and E8/E9 rel32 xrefs and bounded capstone detail windows only.

Claim A1: little-endian dword 68c57c00 for 0x7cf768 and 62c57c00 for 0x7cf762 have zero exact occurrences in .text, .rdata and .data.
Claim A2: raw E8 and E9 rel32 xrefs targeting 0x7cf768 or 0x7cf762 are zero.
Claim A3: exact token a384c58700 at 0x7cf779 is a store into global 0x87c584, and all five exact 0x87c584 token hits in .text are 0x7c9475, 0x7cf763, 0x7cf779, 0x7d0f9c and 0x7d339d.
Claim B1: body 0x7c946e ends at ret c3 0x7c94bb and contains zero E8 or E9 references to 0x7c9442; its only E8 calls are 0x7cd9f5, 0x7cfb13 and 0x7cda56.
Claim B2: body 0x7c9442 begins with 837c2404e0 and has E8 at 0x7c944d targeting 0x7c946e, establishing the reverse direction.
Claim B3: raw E8 xrefs to 0x7c9442 across .text are exactly 0x7c8e1d and 0x7c943a, both with final push of dword ptr [esp+8].

Deliverables in _r320/audit/: evidence.py, AUDIT_REPORT.txt, run_output.txt. Report a verdict PASS or FAIL for each claim and for each control. No backticks in card or report.
