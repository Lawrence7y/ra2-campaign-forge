# R297T cross-family audit of indirect references and slot0 vptr install direction

You are a read-only cross-family auditor. Requested budget: 50 turns. Do not launch gamemd.exe. Do not modify any file under the repository. Do not use whole-text detail disassembly. Verify the static claims below from the prepared corpus, PE, symbols.json and executor artifacts. Emit one consolidated audit file at /home/t628/projects/ra2-campaign-forge/_r297/audit/AUDIT_R297T.md and one reproducible checker at /home/t628/projects/ra2-campaign-forge/_r297/audit/audit_r297t.py. One checker command must emit all evidence and self-tests.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
Expected sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Expected sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json
Expected sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Executor artifacts to audit:
/home/t628/projects/ra2-campaign-forge/_r297/indirect/evidence.py
/home/t628/projects/ra2-campaign-forge/_r297/indirect/result.txt
/home/t628/projects/ra2-campaign-forge/_r297/slot0/evidence.py
/home/t628/projects/ra2-campaign-forge/_r297/slot0/result.txt
/home/t628/projects/ra2-campaign-forge/_r297/slot0/SUMMARY_B.md

Claims to test:
C1. Twelve body entries 49db6a 5a6502 5a82d2 6263cd 626791 626998 626aac 626c5e 626d97 627017 62716a 697097 have zero computed E8 callers, zero operand-text call rows, zero operand-text jmp rows, zero indirect call rows and zero indirect jmp rows. There is exactly one operand-text branch hit, at 0x49db2a jne 0x49db6a, and it is not a call.
C2. The detector controls hold: computed E8 calls to 0x7c8e17 are 2832, fake 0x7c8e18 zero, operand text 0x7e5bc4 is 13, fake 0x7e5bc5 zero, and plus-one fake body entries zero.
C3. All four slot0 entries 0x49ee10 0x49f040 0x49eff0 0x49efa0 are push esi function entries. Their ret-bounded slices each have 24 rows and one c706 vptr store.
C4. The vptr stores are 0x49ee16 writes 0x7e5c24, 0x49f046 writes 0x7e5c04, 0x49eff6 writes 0x7e5c04, 0x49efa6 writes 0x7e5c24. PE bytes are c706245c7e00, c706045c7e00, c706045c7e00 and c706245c7e00 respectively.
C5. Using symbols.json bases, 0x49ee10 and 0x49f040 store a base-class vtable different from their own, while 0x49eff0 and 0x49efa0 store their own vtable. So verdict H2 is supported and the claim all four are base installs is false.
C6. Four canonical PAD RTTI chains bind vtable -4 to COL, COL+12 to TD, TD+8 to inline name, and PE slots equal the JSON vfuncs for vtables 0x7e5bc4 0x7e5be4 0x7e5c04 0x7e5c24.
C7. The slot0 entry addresses have zero operand-text references in the whole TSV, and fake slot0 addresses 0x49ee11 0x49f041 0x49eff1 0x49efa1 have zero counts.
C8. Result artifacts have the hashes, LF, CR and backtick counts claimed in the executor summaries. Treat embedded self-footer hashes as pre-append and report whole-file hashes separately.

Use exact address-token boundaries and one streaming pass over insn.tsv. For PE reads use bounded VAddress to file-offset conversion. Emit PASS, REFUTED or COMPATIBLE for each claim with the exact measured numbers and positive and negative controls. Include a final verdict line. No guessed numbers. No runtime inference.
