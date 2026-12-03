# R293CM Audit - deepseek - auditor - 50 turns

Read-only cross-family audit. Do not write or modify any file. Work directory /home/t628/projects/ra2-campaign-forge. Audit the two hy4flash-free deliverables from cards R293CK and R293CL at /home/t628/projects/ra2-campaign-forge/_r293/r293ck/cardA.py, /home/t628/projects/ra2-campaign-forge/_r293/r293ck/cardA.txt, /home/t628/projects/ra2-campaign-forge/_r293/r293cl/cardB.py, /home/t628/projects/ra2-campaign-forge/_r293/r293cl/cardB.txt. If a file is missing, say so explicitly and continue with the remaining items.

Audit items:
P1. Whether each required section T1 through T6 in both cards has measured addresses, bytes, and counts, rather than estimates or omissions. Mark each complete, missing, or suspected fabrication.
P2. For card A, verify against insn.tsv that all writes to 0xabfda0 are classified correctly, especially mov dword ptr [0xabfda0],reg as write and mov eax,0xabfda0 as immediate load rather than memory write. Check the counts of immediate 0x7eed20 and 0x7eed40.
P3. For card A, verify the first-ret function boundaries of the eight 0x7eed20 write sites and the contrast site 0x5d5b28. Look for truncation or missed call targets caused by stopping at an early ret.
P4. For card A, independently verify the bodies and direct callers of 0x7c8e17, 0x7c9442, 0x7c946e, 0x7c8b3d, and 0x7c93e8. Check whether the claimed allocator and deallocator argument chains are consistent with push instructions in 0x5d8730 and 0x5d86d0.
P5. For card B, verify the full instruction streams of 0x5d8730 and 0x5d8590. Confirm whether both have multiple ret instructions and whether the +0x10 field write exists only in one body. Check for any branch that could make the two bodies the same optimized implementation.
P6. For card B, verify PE bytes at vtables 0x7eed1c and 0x7eed3c and symbols.json entries for vtable_va 0x7eed20 and 0x7eed40. Check that slot indexes and class names are correct.
P7. Verify positive and negative controls: 0x5d5af1 write bytes, 0x5d86d0 single caller at 0x5d7d08, zero direct call landings to 0x5d8730 and 0x5d8590, and PE windows matching insn.tsv bytes.
P8. Check for overclaims: static trigger candidate described as runtime trigger, direct vtable data described as function call, read access described as write, or class name asserted without symbol support. Report any REFUTED statement with exact address and bytes.

Discipline: complete all P1 through P8 in one pass; no per-item command drip. Do not inspect harness, server.py, re_guardian.py, re-tool source, COMPACT_STATE slot bytes, st_mtime_ns, or control-character censuses. No backticks anywhere in the audit output. Give a final line with counts of CONFIRMED, REFUTED, and UNDETERMINED items.
