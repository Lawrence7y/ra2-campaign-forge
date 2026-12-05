R323S2 CARD A: vtable slot identity for the this-in-ecx indirect calls

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use one Python script and one command to emit all evidence. Use only _r281_lead/insn.tsv, ra2bench/gamemd.exe and out/reverse/symbols.json. All output files must be LF only with zero CR bytes and zero backtick characters. Do not modify gates, FACT_INDEX, invariants, four-piece files, or any prior round directory. You may write only inside _r323/cardA_slot/.

Question Q: at the four surviving this-in-ecx dispatch sites, is the loaded vtable pointer compatible with the RTTI class named DynamicVectorClass at 0x7e4e78, and which named functions are reached by the actual calls dword ptr [edx+8] and dword ptr [edx+0x3c8]?

Relevant anchors from R323: stores write literal 0x7e4e78 at 0x59aa1f and 0x70960d. Calls 0x59aaaf, 0x59ac02 and 0x7096e4 use dword ptr [edx+8]. Call 0x70975d uses dword ptr [edx+0x3c8]. The vtable candidate 0x7e4e78 has seven slots before its terminating zero dword; 0x7e4db8 has 55 slots. A different class or a stale pointer would change the slot identity.

Distinguishing observation: read the PE bytes at vtable VAs 0x7e4e78 and 0x7e4db8, enumerate the nonzero dword slots until the first zero, and compare those addresses to symbols.json classes and to TSV entry rows. H1 is supported if symbols.json names 0x7e4e78 as a class with exactly seven vfuncs matching the seven PE slots and if the three +8 calls resolve to a named function that is present as a TSV entry. H2 is supported if the symbols record is absent, the PE slot list disagrees with the symbols vfunc list, or the +8 call target is not a present TSV entry. The +0x3c8 site must be classified separately as OUT_OF_RANGE for 0x7e4e78, because slot 0x3c8 is byte offset 968 and the vtable terminates after seven dwords. RTTI class identity is static metadata, not a runtime object claim.

Hypotheses:
H1: PE slot bytes at 0x7e4e78 match a named seven-vfunc class in symbols.json and the +8 target has a matching named vfunc and TSV entry row.
H2: the PE and symbols bytes do not support that match, or the +8 target has no TSV entry row.
Additional required classification: the +0x3c8 call is OUT_OF_RANGE for a seven-slot vtable, and if 0x7e4db8 also lacks a slot at 0x3c8 it must be reported as OUT_OF_RANGE for both candidates.

Corpus hashes to assert:
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
SYM /home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r323/cardA_slot/evidence.py that streams the TSV once into a set of entry addresses and total row count, reads the three corpus files, and emits all evidence in one file /home/t628/projects/ra2-campaign-forge/_r323/cardA_slot/result.txt. For each vtable VA 0x7e4e78 and 0x7e4db8 print:
1. file offset computed as VA minus image base 0x400000, raw 64 bytes, the dword list until the first zero, and the byte offset and value at +8 and +0x3c8 when present.
2. every symbols.json class whose vtable_va equals the VA, with name, type_descriptor_va, col_va, vfunc_count, bases, vfuncs, and an exact list equality check against PE dwords.
3. for each unique PE dword, whether the address exists as a TSV entry row and the first TSV row bytes and assembly when present.
4. decode the first eight instructions of each TSV entry target using capstone detail=True and report the first instruction writing ecx or the first ret if earlier.
5. for the +8 calls, print named class and named vfunc when symbols match, plus TSV entry presence. For the +0x3c8 call, print OUT_OF_RANGE if the byte offset exceeds the last slot.
6. controls: three hashes pass, TSV rows 1392706, symbol count 988, PE raw bytes match expected anchors at 0x7e4e78 first dword 0x477b10 and 0x7e4db8 first dword 0x478630, fake address 0x7eafd has zero exact token hits in TSV, result file zero CR and zero backticks.
7. final verdict line H1 if PE/symbols match and +8 target is a TSV entry, otherwise H2, plus the separate +0x3c8 classification. Do not claim runtime execution or object identity.

Final files: _r323/cardA_slot/evidence.py, _r323/cardA_slot/result.txt, _r323/cardA_slot/SUMMARY_A_SLOT.md with verdict, slot table, class record, hashes, controls and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
