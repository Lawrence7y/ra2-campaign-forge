# R318 Audit Card - allocator continuation and callback thunk

You are a static reverse-engineering auditor on t628, using HY4 Flash Free. Requested budget 80 turns; deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Re-derive every number from the corpus, PE and symbols yourself; do not trust the executor summaries.

Two executor claims need independent audit.
Claim A: 0x7c946e is a two-path small-block allocator. If size <= bound [0x87c584], it uses an internal critical-section-protected pool via 0x7cd9f5, 0x7cfb13, 0x7cda56; otherwise it rounds size up to 16 bytes and calls IAT slot 0x7e1278, which resolves to KERNEL32 HeapAlloc with heap handle [0xb78b9c].
Claim B: 0x7d06e8 is a generic callback-invocation thunk reading a function pointer from global 0xb782c8, returning 0 if null or if the callback returns 0, else 1; the global is swapped under a critical section by 0x7d06be, and 0x7d06e8 is called from the allocator retry loop at 0x7c9461 as well as 0x7d1063 and 0x7d33df, so it is a callback hook plugged into the allocator, not an allocator itself.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Method: write ONE Python script at /home/t628/projects/ra2-campaign-forge/_r318/audit/audit.py that performs one streaming TSV pass plus bounded PE and symbols reads and emit /home/t628/projects/ra2-campaign-forge/_r318/audit/AUDIT.txt. In that one run collect:
1. all hashes, corpus row count, result CR count and result backtick count.
2. strict bodies with first ret inclusive and cap 256 rows for 0x7c946e, 0x7d06e8, 0x7d06be, 0x7cd9f5, 0x7cda56; print full rows and body row counts.
3. exact-token census for 0x87c584, 0xb78b9c, 0x7e1278, 0xb782c8, 0x7d06e8, 0x7d06be and fake tokens 0x87c585, 0xb78b9d, 0x7e1279, 0xb782c9, 0x7d06e9; classify writes versus reads.
4. import resolution of IAT VA 0x7e1278 via pefile: DLL name, symbol name, hint.
5. direct call xrefs to 0x7c946e, 0x7cd9f5, 0x7cfb13, 0x7cda56, 0x7d06e8 and 0x7d06be, with all sources and counts.
6. PE byte reads of 16 bytes at VAs 0x7c946e, 0x7d06e8, 0xb782c8 and 0x7e1278, computed with correct section mapping.

Controls: POS-A1 body 0x7c946e row 0x7c9473 cmp esi dword ptr 0x87c584; POS-A2 call dword ptr 0x7e1278 at 0x7c94b3; POS-B1 body 0x7d06e8 call eax at 0x7d06f5; POS-B2 0x7d06be writes 0xb782c8 at 0x7d06d2 and reads it at 0x7d06ca; NEG-A fake tokens 0x87c585 0xb78b9d 0x7e1279 zero; NEG-B fake tokens 0xb782c9 0x7d06e9 zero. For each claim print one of AGREE, DIVERGENT or UNVERIFIED with exact numeric support. If a claim diverges, state which specific subclaim fails and the observed number. All files LF only, zero CR and zero backticks. Final message must contain a line starting VERDICT with the two audit outcomes.
