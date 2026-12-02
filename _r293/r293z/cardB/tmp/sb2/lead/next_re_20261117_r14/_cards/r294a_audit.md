# R294A Audit - deepseek - audit - 50 turns

Read-only cross-family audit on t628. Never start gamemd.exe. Never inspect harness source, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. Write no backticks anywhere. Write only under /home/t628/projects/ra2-campaign-forge/_r294/r294a/audit. Use ONE Python command that emits all evidence, statistics, positive and negative controls, and self-checks in one single pass. Request 50 turns and finish in one pass.

Audit these claims about gamemd.exe static evidence:

Claim 1: In function 0x48e740, there are 102 esi-relative mov stores, 96 distinct displacements; exactly 56 stores target the cleanup set 0x0c..0xe8 step 4, one per displacement, all sourced from ebx which is zeroed at 0x48e751 xor ebx,ebx and not rewritten before the last such store at 0x48e84c. Therefore the cleanup slots are cleared in one uniform phase, not multiple typed phases.

Claim 2: The only vtable immediate in the function body is 0x48e93b c70658537e00 = mov [esi],0x7e5358, installed after the last cleanup-slot store. The only push immediate allocation is 0x48e955 push 0x100.

Claim 3: Direct callers of 0x490490 are exactly 0x49040a, 0x4911df, 0x49121a, verified by E8 rel32 from raw bytes. 0x49040a and 0x49121a have thin-shell hosts 0x490400/0x491210 that install 0x7e5358 before the call; symbols.json maps 0x7e5358 to ConvertClass, vfunc_count 1, sole vfunc 0x491210.

Claim 4: 0x4911df sets ecx=esi at 0x4911dd; esi comes from 0x4911bc mov esi,[esp+0x18], and the host function 0x491100 obtains that value from 0x49112a mov ecx,[ecx+eax*4]. Its upstream constructor 0x556520 installs vptr 0x7ed0a4 at 0x556523 c706a4d07e00 and calls ConvertClass shell 0x490400 at 0x556529. symbols.json maps 0x7ed0a4 to LightConvertClass, vfunc_count 2. Therefore 0x4911df is a LightConvertClass path, not the same exact class as claims in 3.

Data: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv, /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json, helper /home/t628/projects/ra2-campaign-forge/_r293/lib293.py. Existing evidence: /home/t628/projects/ra2-campaign-forge/_r294/r294a/EVIDENCE_R294A.md, /home/t628/projects/ra2-campaign-forge/_r294/r294a/lead_recalc.py, /home/t628/projects/ra2-campaign-forge/_r294/r294a/cardA/REPORT.txt.

For each claim independently, emit the exact source addresses, raw bytes, instruction TSV lines, symbol entries, and PASS/FAIL. Distinguish a genuine contradiction from a difference in counting口径. Check positive control (known vptr bytes and E8 bytes) and negative control (a displacement outside the cleanup set such as 0x178). Write audit/audit.py, audit/audit.txt. State clearly if any claim is unsupported or overstated.
