# R307B Card B - 0x87c2a8 indexed array and relation to 0x87bf50 objects

Static reverse-engineering executor on t628. Requested budget 80 turns, deliver early once reproducible. No gamemd.exe launch. No whole-text detail disassembly. Stream the decoded TSV and use bounded PE byte reads only.

Question: the only four operand references to 0x87c2a8 in the corpus form a dword array indexed by eax*4 with a zero comparison at 0x7cd9fc, an lea at 0x7cda04 and a push at 0x7cda5c. Is this array plausibly a per-object companion table for the 20 stride-0x20 objects at 0x87bf50 published through 0xb78bc4, or is it an unrelated structure? Distinguishing observation: strict-body reconstruction around the four sites showing how eax (the index) is obtained, whether it is bounded by a constant 0x14 or a global, whether any body loads 0xb78bc4 or 0x87bf50-derived pointers, and what the indexed dword is used for.

Hypotheses:
H1: the array is a companion index table sharing the same 20-way index domain as the b78bc4 object table, evidenced by an index bound of 0x14 or an equivalent global and by co-occurrence with b78bc4 or object-field access in the same bodies.
H2: the array is unrelated, with no shared bound or co-occurrence; report the actual index source and body semantics instead.

Corpus and hashes are identical to Card A: _r281_lead/insn.tsv, ra2bench/gamemd.exe, out/reverse/symbols.json as listed in the goal baseline. Verify all three hashes in your script.

Once-only evidence command: write /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307b/cardB/evidence.py that performs ONE streaming TSV pass and bounded PE reads, emitting all results in one run to result.txt in the same directory. Required output:
1. hashes and row count; the exact four rows containing operand token 87c2a8.
2. Strict bodies from nearest preceding ret through first following ret capped at 200 instructions for 0x7cd991, 0x7cd9fc, 0x7cda04, 0x7cda5c; print every instruction. Identify where eax comes from at each indexed access (call result, field load, loop counter), any compare with immediate 0x14 or a global bound, and any co-occurrence of operand tokens b78bc4, 87bf50, 87c2a8.
3. PE anchors: 32 hex bytes at each of the four file offsets, and the raw bytes at the file offset corresponding to 0x87c2a8 and 0x87bf50. State whether those VAs are in a BSS-like raw-unbacked region.
4. Count how many rows in the whole TSV contain operand token b78bc4 within these four bodies; print the exact number.
5. Positive control: all four known 87c2a8 rows appear in the pass. Negative control: fake token 87c2a9 yields zero rows. Print result CR count and backtick count. Choose H1 or H2 strictly from output. All files LF only, zero CR and zero backticks. Deliver evidence.py, result.txt, SUMMARY_B.md with verdict, body evidence, controls, hashes and actual turn count.
