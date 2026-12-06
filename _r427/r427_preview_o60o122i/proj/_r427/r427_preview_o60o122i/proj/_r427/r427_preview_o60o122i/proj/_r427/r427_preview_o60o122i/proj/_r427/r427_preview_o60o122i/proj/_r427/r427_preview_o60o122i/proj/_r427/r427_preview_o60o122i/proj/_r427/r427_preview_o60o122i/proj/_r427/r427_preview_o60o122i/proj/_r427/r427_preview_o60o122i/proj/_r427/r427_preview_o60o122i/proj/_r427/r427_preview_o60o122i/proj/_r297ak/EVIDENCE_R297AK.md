# R297AK Static Binary Evidence - scope reconciliation of 0x2d writer coupling

## Questions and discriminators

Q1: are the 34 non-stack byte stores to object offset 0x2d coupled to vptr installers. H1 requires a majority of writer bodies to contain or be invoked by bodies containing vptr-like literals. H2 requires every writer body to be independent. The distinguishing observation is a ret-bounded body census plus exact decoded E8/E9 edges and immediate literal stores.
Q2: do callers of the two boolean flag wrappers 0x723ea0 and 0x723eb0 install one of the three shared vtables 0x7e195c, 0x7edfac and 0x7f108c. H1 requires at least one such caller body. H2 requires zero. The distinguishing observation is the exact decoded caller-edge census and the literal set inside each caller body.

## Provenance and controls

Binary ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Corpus _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e with 1392706 rows and no duplicate addresses. Image base 0x400000. Positive decode control: bytes e8f1600000 at 0x40100a decode to call 0x407100. Negative PE control: byte at 0x6d024e is 0x8b. All detail decoding was on small windows only; no whole-.text detail disassembly, no gamemd launch and no dynamic claim.

## Result A: two counting scopes for writer to vptr coupling

The 34 non-stack byte stores to [base+0x2d] with base eax, ecx, edi, edx or esi split into 9 immediate stores and 25 eight-bit register stores. Base groups are eax 2, ecx 4, edi 2, edx 1 and esi 25, spanning 30 distinct ret-bounded bodies. Fake offset 0x2e has 6 rows.

Sixteen of the 30 writer bodies contain at least one immediate dword store with literal in the wide range 0x7e0000 through 0x810000. Two writer bodies without a local vptr store are reached by in-range decoded caller edges whose caller bodies contain wide-range vptr stores: 0x4326be from bodies 0x5c07ca and 0x5cc756, and 0x723e9e from body 0x4b6c2c. This gives the wide-scope Card A result 18 of 30. Exact decoded edges to writer body starts are zero, so this is an in-range caller-body relation, not exact-start call graph reachability.

Body 0x723e9e to 0x723f6a has zero exact decoded E8 or E9 edges to its start and 21 in-range edges into the body, including caller 0x4b74a7 inside 0x4b6c2c. Body 0x4b6c2c contains 18 wide-range vptr-like immediate stores, for example 0x4b6dd0 literal 0x7e81a4 and 0x4b750e. None of them is one of the three shared vtables.

## Result B: wrapper callers are disjoint from the three shared tables

The thin wrappers have exact decoded E8/E9 in-edges 10 to 0x723ea0 and 9 to 0x723eb0. Fake targets 0x723ea1 and 0x723eb1 have zero edges. The 19 caller sites collapse to 12 ret-bounded caller bodies under the lead exact predecessor method; Card B reports 11 because of a different body grouping. No caller body contains an immediate dword store of any of 0x7e195c, 0x7edfac or 0x7f108c. Thus Card B H2 is correct under the narrow three-table scope.

Raw dword hits and TSV operand rows for the three tables match at 4, 2 and 1. The seven known store sites are 0x40d1bc, 0x40d29b, 0x5bda68 and 0x5be0b4 for 0x7e195c, 0x5be9cd and 0x6cfe6e for 0x7edfac, and 0x6922cb for 0x7f108c. All are disjoint from the wrapper caller body addresses in 0x488xxx, 0x4b6xxx, 0x6a6xxx and 0x6d1xxx. No runtime table selection is claimed.

## Recomputation and audit

Free executor task 1722 wrote _r297ak/cardA with verdict H1 in the wide scope; it used 51 turns and 684 seconds with an OVERTIME note against the 8-minute minimum budget. Free executor task 1723 wrote _r297ak/cardB with verdict H2 in the narrow scope; it used 26 turns and 265 seconds with no OVERTIME. Lead rule-D script _r297ak/lead/lead_ruleD.py passes 37 of 37 checks in _r297ak/lead/lead_ruleD.txt. Lead adjudication _r297ak/lead/adjudicate.py establishes that the two verdicts are scope-dependent and factually consistent. Free auditor task 1724 used 40 turns and 435 seconds with no OVERTIME and returned CONFIRMED for all five adjudication claims; per rule D the lead scripts above were recomputed independently and no auditor prose was accepted without recomputation.

Final interpretation: the 0x2d writer population is strongly coupled to vptr installers in the wide sense, but the two thin flag wrappers are not part of the three-table shared-vtable class family. No gamemd launch, no dynamic claim, no gate or FACT_INDEX edit, no meta-audit topic and no forensic orphan.
