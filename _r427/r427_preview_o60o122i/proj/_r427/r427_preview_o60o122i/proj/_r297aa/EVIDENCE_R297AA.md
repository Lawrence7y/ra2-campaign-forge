# R297AA Static Binary Evidence - caller provenance and global-body in-edges

## Questions and discriminators

Question A: for the three decoded direct E8 call sites to comparator 0x7d0f45, do they share one argument provenance chain?
Discriminator: H1 one shared producer and argument template; H2 distinct producers, templates or transformations.

Question B: do the 15 ret-bounded bodies referencing globals 0xB78B94, 0xB78B98 and 0xB78B9C have one shared caller pattern and lifecycle role?
Discriminator: H1 shared caller set and role; H2 distinct caller sets, mixed roles, or no decoded in-edges.

## Binary and corpus provenance

Binary: ra2bench/gamemd.exe, PE32, ImageBase 0x400000. Corpus: _r281_lead/insn.tsv, 1,392,706 address-sorted decoded instruction rows, first 0x401000, last 0x7e038c. No gamemd launch and no whole-.text capstone detail disassembly. Executor A used detail=False tiny windows; executor B read TSV text and PE bytes.

## Result A: three distinct argument provenances

Exact E8 source census to 0x7d0f45 is exactly three: 0x7c9745 bytes e8fb770000, 0x7daaba bytes e88664ffff, 0x7daae2 bytes e85e64ffff. Lead rule-D recomputation reproduced 3/3 sources and 3/3 computed targets.

- 0x7c9745: body (0x7c96f7, 0x7c9789], last conditional branch jae 0x7c9733; contiguous push operands are eax and dword ptr [0xb78bc0]; eax comes from call 0x7d107d plus 0x10.
- 0x7daaba: body (0x7daa38, 0x7dab9e], last conditional branch je 0x7daaa4; contiguous push operands are eax and dword ptr [ebp-4]; eax is shl eax,2 from esi.
- 0x7daae2: same body (0x7daa38, 0x7dab9e], last conditional branch jge 0x7daad5; contiguous push operands are eax and edi; eax is lea eax,[esi*4+8].

Pairwise immediate-token and contiguous-push templates are all unequal. Verdict A: H2, no shared producer or argument template. Positive control: 0x7cfbdf bytes e838020000 decodes call 0x7cfe1c. Negative control: 0x7daab5 has no TSV row and raw first byte 02, not E8.

## Result B: distributed bodies and mixed in-edges

Raw LE32 hits in .text recomputed by lead: 0xB78B94 = 16, 0xB78B98 = 13, 0xB78B9C = 17, negative control 0xB78B9D = 0. The 15 target bodies have 29 exact decoded E8/E9 in-edges listed in card_b_result.md; lead rule-D parsed all 29 claimed source rows and reproduced 29/29 source address, byte sequence, decoded mnemonic and target triples from insn.tsv. Distinct caller sets and mixed READ_OR_PASS / WRITE_OR_MODIFY byte-evidence roles are present. Verdict B: H2, no one shared caller pattern or one lifecycle role. Total decoded E8/E9 rows in the corpus is 71545; the executor reported 71538 under its filtered counting scope, so the filtered value is not used as an unqualified total.

## Audit and rule-D disposition

Free executors: #1683 5 turns 166 s and #1684 15 turns 150 s, both requested 80 turns, no OVERTIME. Free auditor: #1685 succeeded with 29 turns and 991 s, with OVERTIME 16.52 min against the 8 min budget; final audit_result.md has FINAL_VERDICT=REFUTED, 116 checks, 112 PASS and 4 FAIL. Lead rule-D recomputation confirmed the audit hash and reproduced the four failures: three direct global writes labelled writes=0 at 0x7cf6ca, 0x7cf794 and 0x7cfe55; calls counted control-flow operations rather than pure call mnemonics; card B lacked an evidence SHA256 section; card A omitted a recomputed pop ecx write row at 0x7daa4a. These are body-label, counting-scope and evidence-section defects in Card B, not a refutation of the three E8 source sites, argument templates, 16/13/17 raw hits, negative control, 15 body count, 29 in-edge triples, or either H2 verdict. The substantive core numbers were recomputed from the corpus and PE bytes by lead: 3/3 E8 sources, 3/3 targets, 3/3 distinct templates, 1/1 positive and 1/1 negative control, 16/13/17/0 raw hits, 29/29 claimed in-edge triples, and the H2 verdicts stand. sha256(card_a_result.md) = 43d86e6fcf81842d03a20614aefeeeffad0399e011a771329e1446eb228ee769. sha256(card_b_result.md) = eec717440f643c34957e5a4bd6bbac7074292f458383f38efec0c47837683043. sha256(audit_result.md) = 89d5d5073505faa2fb0d28590ccf090d008df3000e37c66c187d310abf4b65f3.

## Safety

No gamemd.exe launch, no dynamic sampling, no whole-.text detail disassembly, no CR invariant or FACT_INDEX/gate modification, no meta-audit topics, no orphan forensic process.
