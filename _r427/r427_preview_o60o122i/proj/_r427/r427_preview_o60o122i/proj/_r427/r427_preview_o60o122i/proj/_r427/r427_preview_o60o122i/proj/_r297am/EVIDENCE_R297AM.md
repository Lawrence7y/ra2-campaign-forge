# R297AM Static Binary Evidence - global read bodies and vtable writer families

## Questions and discriminators

Q1 asks whether all five read sites of global 0xb0cc1c feed the 0x6d1770 and 0x6d17b1 dispatch pair through 0xb0cb78 and 0xb0c1c0 plus index times 0x60. H1 requires every read body to reference both tables, a decoded E8 or E9 in-edge path into a dispatch body, and decoded in-edges into the dispatch bodies only from their own paired bodies. H2 follows from any failure. The distinguishing observation is the ret-bounded body census and decoded rel32 edge list rather than token endpoints.

Q2 asks whether the three raw-dword-discovered vtable slot zero writer families form one shared construction pattern or several disjoint families. H1 requires the same object base and offset plus shared decoded caller structure. H2 follows from differing bases or offsets or disjoint body edges. The distinguishing observation is the seven raw store sites, decoded ModRM displacement, body boundaries and exact decoded E8 and E9 in-edges.

## Provenance and controls

Binary sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e with 1392706 rows, zero malformed rows and zero address-order inversions. Image base 0x400000. PE byte checks used section-aware seeks; no whole-.text detail disassembly was used, no gamemd launch occurred, and no dynamic claim is made. Fake tokens 0xb0cc1d, 0x6d1771, 0x6d0a21, 0x7e195d, 0x7edfad and 0x7f108d all produced zero hits or zero decoded in-edges. Gate files and FACT_INDEX were not edited. No meta-audit topic was touched.

## Result A: five global read bodies are not call-graph feeders of the dispatch pair

The six operand-token rows for 0xb0cc1c are one write at 0x6d0081 with bytes a31cccb000 and five reads at 0x6d0782, 0x6d10ac, 0x6d143a, 0x6d177b and 0x6d17b8. All five read bodies contain both 0xb0cb78 and 0xb0c1c0 token references by the executor and auditor body-start convention: 0x6d0782 body references 1 and 1, 0x6d10ac references 2 and 2, 0x6d143a references 1 and 1, 0x6d177b references 1 and 1, and 0x6d17b8 references 1 and 1. The lead rule D script used a different nop-boundary body start and therefore recorded zero for each pair; the difference is a boundary convention only, and the table-reference rows are unchanged.

Decoded E8 and E9 in-edges into the body starts are 0x6d0680 from 0x6922f4, 0x6d0fd0 from 0x6d03cc, and 0x6d1200 from 0x6d0525, 0x6d094d and 0x6d1640. The two dispatch starts 0x6d1770 and 0x6d17b1 have zero decoded E8 and E9 in-edges. The read site 0x6d17b1 is reached by a rel8 jne token at 0x6d1779, but that is not a decoded E8 or E9 edge. PE byte anchors at 0x6d177b and 0x6d17b8 are a11cccb000 and 8b0d1cccb000, matching the TSV rows; the card expectations a28bccb000 and 8b0dbccb000 were malformed or mistyped. Raw dword hits for 0x6d1770 are exactly 0x7e195c, 0x7edfac and 0x7f108c, and for 0x6d0a20 exactly 0x7e19a4, 0x7edff4 and 0x7f10d4. Verdict H2: the five reads share table formula evidence but do not have decoded direct call or jump edges into the dispatch pair.

## Result B: three disjoint vtable slot zero writer families

The seven immediate store rows split by target value into four stores of 0x7e195c at 0x40d1bc, 0x40d29b, 0x5bda68 and 0x5be0b4, two stores of 0x7edfac at 0x5be9cd and 0x6cfe6e, and one store of 0x7f108c at 0x6922cb. Destination forms are absolute 0x884d00, ebx plus 0x5518, esi plus 0x5518, ebp plus 0x5518, esi plus 0x5518, edi plus zero and esi plus 0x5518. Thus one store is absolute and one uses offset zero; five use offset 0x5518.

Under the lead first-real-instruction body convention the seven body starts are 0x40d1b0, 0x40d290, 0x5bda40, 0x5bdf70, 0x5be9b0, 0x6cfe20 and 0x692290, with exact decoded E8 and E9 in-edge counts 0, 0, 1, 1, 1, 1 and 1. The executor and auditor used earlier nop or padding boundaries and recorded seven starts with zero decoded in-edges. Both conventions agree on seven distinct body starts and three disjoint value families, so the body-start discrepancy does not change H2. Raw dword hits in .text confirm the immediate values at the seven store sites. Verdict H2: the three vtable slot zero values do not share one construction pattern; they are several disjoint families.

## Recomputation and accounting

Free executor task 1730 wrote _r297am/cardA with verdict H2 and used 21 turns and 392 seconds with no OVERTIME; free executor task 1731 wrote _r297am/cardB with verdict H2 and used 33 turns and 526 seconds with an OVERTIME note; free auditor task 1732 wrote _r297am/audit with REFUTED and used 32 turns and 526 seconds with an OVERTIME note. The auditor rejected three card-side labels, and the lead rule D script independently confirmed the corrected values. Per rule D the auditor prose was not adopted directly. Lead script _r297am/lead/lead_ruleD.txt independently streams the TSV and seeks the PE; after correcting the card-side E8 label, the two malformed byte expectations and the body-edge and assertion-order labels, it reports 31 of 31 checks passing with no FAIL lines. No GPU or network evidence exists in this round. All files are LF with zero CR and zero backticks.
