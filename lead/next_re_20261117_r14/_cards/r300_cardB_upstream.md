# R300 Card B upstream callers
Question: trace the two callers 0x7c8e1d and 0x7c943a of 0x7c9442 upstream to their own callers and test whether the untouched entry [esp+4] is a slot index or an object pointer.
Decide H1 slot index, H2 object pointer, or H3 indeterminate, and state which observation discriminates.
Work only statically on ra2bench/gamemd.exe and the existing reverse-engineering TSV. Do not launch gamemd.exe and do not infer runtime values.
Do one consolidated command that outputs all evidence, statistics, sha256, positive and negative controls. Use disasm_lite for any linear scan; enable detail only for hit addresses.
Produce _r300/cardB/result.txt and SUMMARY_B.md under the project root. Include:
1 Exact direct callers of 0x7c8e17 body and 0x7c9430 body, with E8 rel32 byte scan and TSV cross references. Note if no callers are found.
2 For each caller found, define strict body between ret boundaries, perform instruction-by-instruction stack-depth accounting from entry to the call, and show whether the argument passed into the body at [esp+4] is written or materialized in-body.
3 Trace at least one upstream level further and identify the source form of its outgoing argument: untouched entry slot, immediate, register derived from object pointer, or index arithmetic.
4 Discriminating evidence: whether the value is ever used as an index into a table or as a base pointer with field offsets. Include PE byte anchors and TSV instruction lines.
5 Positive control: a known index-passing call chain if present. Negative control: an immediate-passing or object-pointer-passing call. State uncertainty honestly.
Report task id and actual turns at the end. No backticks anywhere in the card or outputs.
