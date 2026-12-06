# R357 EVIDENCE — gamemd.exe static producer chains and enclosing dispatch object

## Question and distinguishing observation

Question A: R356 found 26 call sites to helper 0x7ca090 whose key argument is produced by lea eax,[eax+esi*4+4]. Do those 26 sites trace to one concrete producer class or stay diffuse? Observation: one esi and eax producer chain per site with exact address, bytes, mnemonic and operands, normalized class counts, concrete global bases with PE memory bytes and whole-corpus xrefs.

Question B: R356 split twelve real jump-table targets in the 0x7ca090..0x7ca226 region into six DIRECT_E8_CALL and six LOCAL_REGISTER_OR_STACK_ONLY. Do these signatures represent two function objects, or one object split by branch-local shape? Observation: enclosing ret-bounded function boundaries, direct call target histograms, IAT resolution, global write counts, vtable call counts, stack footprint, ret bytes, and whole-corpus xrefs to the function start.

## Verdicts

Card A task 2168: VERDICT H1, concentrated. All 26 sites decode from PE and corpus bytes to E8 call 0x7ca090, and all 26 have PE/TSV byte agreement for both the call and the key lea write. Producer classes are 4 distinct; the top class eax, dword ptr [GLOBAL] occurs 46 emitted steps. Site classes are 2: esi,eax plus eax,dword ptr [GLOBAL] at 20 sites, and esi,dword ptr [esp+IMM] plus eax,dword ptr [GLOBAL] at 6 sites. All 26 sites have at least one concrete GLOBAL in the chain. Eighteen distinct concrete global bases occur; each has nonzero whole-corpus xrefs (range 7 to 114), and all 18 lie in the uninitialized tail of .data. Fake target 0x7ca091 has zero E8 calls, fake producer class zero matches, site+1 control negative.

Card B task 2169: VERDICT H2, one object. All twelve targets lie inside one ret-bounded region 0x7ca090..0x7ca226 with four ret rows at 0x7ca1ee, 0x7ca1fa, 0x7ca20c and 0x7ca226. The six direct and six local groups share the same enclosing window and both contain the same single E8 target 0xf07d1e7e with no IAT match. No repeated E8 or import signature separates the groups. Absolute global writes 0, vtable-style indirect calls 0. Whole-corpus xrefs to 0x7ca090: 188 E8, 0 E9, 0 FF25. Six literal slot+1 or start+1 fake controls collide with real corpus rows in this overlapped literal-pool region; they are disclosed and excluded from the verdict gate, while 24 of 24 strict row-fake controls pass.

## Anchors and hashes

TSV /_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, 0 parse failures.
PE ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
Prior Card A result sha256 2c533dced3b183874cf1428d701cad4c2fc7a00d784bc1c204b51214a064e18a.
Representative key write: 0077f4b2 8d44b004 lea eax,[eax+esi*4+4], call at 0077f4b8 e8d3ab0400.
Representative producer chain: 0077f4a6 a12865b700 mov eax,[0xb76528], 0077f477 8b742410 mov esi,[esp+0x10].
Representative repeated global pairs: 0xb73aa8 and 0xb73ab0, 0xb76980 and 0xb76988, 0xb779b0 and 0xb779b8.
Function-start xref: 0x7ca090, 188 E8 call rows in corpus.

## Controls and recompute

Both execution cards emitted positive and negative controls. Lead independent recompute at _r357/lead/lead_recompute.txt: 32 checks, 32 PASS, 0 FAIL. It re-streams TSV once, re-parses PE once, verifies all 26 call sites, key writes, 18 global xrefs, producer class counts, 12 target bytes, function-start E8 xrefs and verdict markers. Cross-family audit task 2170 returned 9 of 9 PASS and CONFIRM; lead replayed the audit and lead-control files in _r357/audit/ with 7 of 7 PASS. No result files contain CR bytes or backticks.

## Hygiene

No gamemd.exe launch, no dynamic inference, no whole-text detail disassembly, no FACT_INDEX or gate edit, no shared ledger edit outside the four-piece append, no orphan forensic processes.
