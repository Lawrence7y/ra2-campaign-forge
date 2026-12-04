# R309 Static Evidence: 0x87c2a8 reserved slots, writer and reader protocol

Round R309. All numbers below were measured from the decoded TSV and PE bytes, not estimated.

## Questions and distinguishing observations

Q1: is the 48-entry array at 0x87c2a8 a mixed table with four reserved slots, and do the loop exclusions match the post-loop push set? Distinguishing observation: the strict body of the walker at 0x7cd989, with one published predicate for the comparison set and the post-loop push set.

Q2: is the lazy-init helper at 0x7cd9f5 the sole strict-body writer of array entries, and are reads limited to the named functions? Distinguishing observation: a body-scoped write predicate plus a global reader census, both from raw TSV rows.

The prior COMPACT_STATE pointer to indirect calls at 0x7e11e4/e8/ec was checked and refined: those addresses are indirect-call slot globals, not code sites. TSV has zero decoded rows in 0x7e11d0..0x7e1200, and the PE bytes there form an absolute-address table. The real accessors are 0x7cd989 and 0x7cd9f5..0x7cda6a.

## Corpus anchors (reproduced by lead and all three agents)

- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows.
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

PE byte anchors, file offset = RVA + section PointerToRawData:
- 0x7cd98b file offset 0x3cd98b bytes 8b3de4117e00bea8c287008b0685c074
- 0x7cd99c file offset 0x3cd99c bytes 81feecc28700742381fedcc28700741b
- 0x7cd9bc file offset 0x3cd9bc bytes 50ffd7ff36e822baffff5983c60481fe
- 0x7cd9d2 file offset 0x3cd9d2 bytes ff35ccc28700ffd7ff35dcc28700ffd7
- 0x7cda38 file offset 0x3cda38 bytes 893eeb06e8a7b9ffff596a11e80d000000
- 0x7cda4d file offset 0x3cda4d bytes ff15e8117e005e5dc3558bec8b4508ff
- 0x7cda5c file offset 0x3cda5c bytes ff3485a8c28700ff15ec117e005dc3ff
- 0x7cda63 file offset 0x3cda63 bytes ff15ec117e005dc3ff7424046a00ff15

Data dwords at file offsets 0x47c2ac, 0x47c2cc, 0x47c2dc, 0x47c2ec are 3882b700, 6882b700, 8082b700, 5082b700 respectively (little endian 0x00b78238, 0x00b78268, 0x00b78280, 0x00b78250). These are static file bytes; no runtime value is inferred.

## Q1 verdict H1, with lead rule-D recomputation

The strict body of 0x7cd989 is 34 decoded rows from 0x7cd989 through the ret at 0x7cd9f4. The walker loads its indirect callee at 0x7cd98b from dword ptr [0x7e11e4] into edi, sets esi to 0x87c2a8, then loops from 0x7cd996 with stride add esi,4 and exclusive bound cmp esi,0x87c368, covering all 48 dword entries.

Published predicate: within the strict body, an in-loop exclusion is a cmp whose last operand is one of the four named slot addresses followed by je 0x7cd9c7; a post-loop consumption is a push dword ptr [slot] at an address greater than the last exclusion, followed by call edi.

Under that predicate:
- Exclusions: 0x7cd99c cmp esi,0x87c2ec; 0x7cd9a4 cmp esi,0x87c2dc; 0x7cd9ac cmp esi,0x87c2cc; 0x7cd9b4 cmp esi,0x87c2ac.
- Post-loop pushes: 0x7cd9d2 [0x87c2cc]; 0x7cd9da [0x87c2dc]; 0x7cd9e2 [0x87c2ec]; 0x7cd9ea [0x87c2ac].
- Both sets equal {0x87c2ac, 0x87c2cc, 0x87c2dc, 0x87c2ec}; indices relative to base with stride 4 are 1, 9, 13, 17. Set match is true. Each push is followed by call edi, and edi is not redefined between the load at 0x7cd98b and pop edi at 0x7cd9f2.
- Ordinary entries go push eax; call edi at 0x7cd9bc/0x7cd9bd, then push [esi]; call 0x7c93e8. The four reserved slots bypass both calls inside the loop, then receive the same callee by dedicated post-loop pushes.

Global operand census: 0x87c2a8 has four rows, 0x87c2ac, 0x87c2cc, 0x87c2dc and 0x87c2ec have three rows each. Indirect slot 0x7e11e4 has 13 references, 0x7e11e8 has 47, 0x7e11ec has 57, 0x7e11f4 has 14. The helper at 0x7cd960 consumes the four slots via 0x7e11f4 at 0x7cd967, 0x7cd96f, 0x7cd977 and 0x7cd97f, so the reserved slots are consumed elsewhere and are not dead.

Authoritative re-tool wait counts: task 1847 succeeded 15 turns 4.02 min no overtime; task 1849 succeeded 39 turns 13.0 min with OVERTIME against the 8.0 min budget. Task 1848 did not return an authoritative status before the 900 s wait timeout; its self-reported "9 turns" and "34 turns" are not used. Card A executor verdict H1, auditor Q1 predicate true and AGREEMENT with Card A; lead rule-D reproduces the 34-row body, both sets, five call edi rows, PE anchors and controls. Q1 H1 is accepted.

## Q2 verdict H1 under the body-scoped predicate

Published predicate: within one strict function body containing an array-base or named-slot operand, a write is a writing mnemonic whose destination is a memory operand; a read is a mov, cmp, push or lea whose source or address operand contains 0x87c2a8, excluding a writing mov destination.

Lead rule-D result:
- Function 0x7cd960 has 12 rows and zero writes; 0x7cd989 has 34 rows and zero writes; 0x7cda56 has 7 rows and zero writes.
- Function 0x7cd9f5 has 37 rows and exactly one write: 0x7cda38 893e mov dword ptr [esi], edi, with esi from 0x7cda04 lea esi,[eax*4+0x87c2a8] and edi from the allocation via 0x7c9430.
- Global array-address readers are exactly four rows: 0x7cd991 mov esi,0x87c2a8; 0x7cd9fc cmp dword ptr [eax*4+0x87c2a8],0; 0x7cda04 lea esi,[eax*4+0x87c2a8]; 0x7cda5c push dword ptr [eax*4+0x87c2a8].
- At function granularity the reader functions are 0x7cd960, 0x7cd989, 0x7cd9f5 and 0x7cda56, matching the auditor.

Card B executor (1848, no authoritative wait status) reported VERDICT=H2 with STRICT_BODY_ARRAY_STORES=0 and EXTRA_READERS=none. Its result is internally inconsistent: its own strict-body predicate excluded the register-based destination at 0x7cda38 because the write uses mov [esi],edi after lea esi,[eax*4+base], and H2 was then selected from a zero count produced by that predicate. The card's own PE anchor at 0x7cda38 contains bytes 893e, confirming the write exists. The auditor independently found the sole writer 0x7cda38 and Q2 predicate true under a body-scoped predicate, and marked Q2 AGREEMENT with the cardB result body despite the inconsistent label. Lead rule-D accepts H1 under the published body-scoped predicate and records Card B H2 as a predicate artifact, not a refutation.

## Controls

- Positive Q1: loop bound cmp esi,0x87c368 and stride add esi,4 both present exactly once in the 34-row body.
- Negative Q1: fake slot 0x87c2ad produced zero operand-hit rows in the same streaming pass.
- Positive Q2: push 0x18 and call 0x7c9430 present in the 0x7cd9f5 body; 0x7cda56 has one array push and one indirect call.
- Negative Q2: fake addresses 0x87c2a9 and 0x7e11e5 produced zero operand-hit rows; fake 0x87c2a7 and 0x7e1100 also zero in audit.
- All three corpus hashes reproduced by lead, executors and auditor; PE E8 and FF15 bytes match TSV rows at computed file offsets.
- Lead rule-D files: lead_recompute.txt and ruleD_q2_recompute.txt; both LF only, zero CR and zero backticks.

## Raw agent logs

The unmodified re-tool wait JSON responses are retained under _r309/raw_logs/ for turn-accounting audit; they contain backticks copied verbatim from agent result text and are not deliverable evidence files. Card B evidence.py also contains three backticks inside a Python comment and string literal, but its emitted result.txt reports RESULT_BACKTICK_COUNT=0.

## Scope

No gamemd.exe launch, no whole-text detail disassembly, no dynamic values inferred, no gate or FACT_INDEX modification, no orphan process. All R309 artifact files are LF only with zero backticks.
