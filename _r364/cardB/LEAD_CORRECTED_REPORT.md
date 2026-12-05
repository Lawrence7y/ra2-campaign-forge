# R364 Card B · lead-corrected report

Lead recompute rejects the card verdict H3 and substitutes VERDICT H2.

Reason: site decoding IS reproducible. The card marked per_row_byte_match false because its printed row byte strings were misaligned relative to the decoded instructions; that is a reporting bug in the card self-test, not a failure to decode the call sites. Independent re-disassembly of the exact bytes at the three selected sites yields clean lea ecx,[eax+esi*4] then call 0x7b46f0 rows. The card's own file_slice_match and detail_roundtrip are true, and the independently measured xref total is 792 (call 766, jmp 25, push 1), identical to R363. Under the card's hypothesis definitions, fewer than three bases besides 0x00b76988 resolve by exact symbol equality, so H2 applies, not H3.

Exact observed numbers:
- Independently recomputed exact-operand xrefs to 0x7b46f0: 792 (call 766, jmp 25, push 1); decoded call/jmp sites 791.
- Distinct scale-4 global bases: 15; bases resolved by exact equality in symbols.json: 1 (0x00b76988 only); besides 0x00b76988: 0.
- Three selected unresolved bases with byte-consistent, cleanly decoded slices: 0x00b73700 at 0x0077c674, 0x00b73710 at 0x0077c854, 0x00b73ab0 at 0x0077c914.
- Each selected call is preceded by lea ecx,[eax+esi*4] and lands on call 0x7b46f0; raw bytes at 0x0077c674 are e877800300, at 0x0077c854 are e8977e0300, at 0x0077c914 are e8d77d0300.
- The stale card report.md claimed 797 xrefs and 17 turns; the final base_map.json records 792 xrefs and is the artifact used by the lead recompute. Lead records this discrepancy rather than silently correcting it.
- Requested turns: 80. Actual turns reported by card: 17 (task 2195 was still marked running in the harness DB when the lead closed; no [OVERTIME] marker was observed).

Artifacts: verify_base_map.py, evidence.txt, base_map.json, card report.md (stale), this lead-corrected report.md.
