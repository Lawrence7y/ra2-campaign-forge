# R364 Card A report

VERDICT: H0

Reason: None of the sampled next non-Blitter classes realizes the conventional layout: vt-8 != col_va and vt-4 != type_descriptor_va for every class, with zero exact operand xrefs to vt-8/vt-4/col_va/type_descriptor_va.

## Exact observed numbers

- Selection recomputed from disk: 988 classes total, 110 Blitter-excluded, 34 invalid-VA, 0 unmapped, 844 qualifying; first ten names listed in evidence.txt.
- Excluded rule inputs: ?$CComObject@VCChatEventSink@@@ATL, ?$CComObject@VCDownloadEventSink@@@ATL, ?$CComObject@VCNetUtilEventSink@@@ATL, ?$DynamicVectorClass@G ; remaining=840 ; candidates=B1, B2, B3, B4 ; control=?$CComObject@VCDownloadEventSink@@@ATL.
- B1 (?$DynamicVectorClass@H): vt=0x007E4E78 col=0x007FCFC8 td=0x0081C058 sec=.rdata off=0x003E4E78
- B2 (?$DynamicVectorClass@I): vt=0x007E37CC col=0x007FBC80 td=0x00818798 sec=.rdata off=0x003E37CC
- B3 (?$DynamicVectorClass@K): vt=0x007F3728 col=0x00809BE8 td=0x00840AA8 sec=.rdata off=0x003F3728
- B4 (?$DynamicVectorClass@N): vt=0x007EDA6C col=0x00805BA8 td=0x0082C068 sec=.rdata off=0x003EDA6C
- CONTROL (?$CComObject@VCDownloadEventSink@@@ATL): vt=0x007F78E4 col=0x0080E9A8 td=0x0084D6F8 sec=.rdata off=0x003F78E4
- B1: vt-8 dword=0x00477960 vs col=0x007FCFC8 -> fail; vt-4 dword=0x007FCFC8 vs td=0x0081C058 -> fail
- B2: vt-8 dword=0x3FF024DD vs col=0x007FBC80 -> fail; vt-4 dword=0x007FBC80 vs td=0x00818798 -> fail
- B3: vt-8 dword=0x006BE075 vs col=0x00809BE8 -> fail; vt-4 dword=0x00809BE8 vs td=0x00840AA8 -> fail
- B4: vt-8 dword=0x005AC640 vs col=0x00805BA8 -> fail; vt-4 dword=0x00805BA8 vs td=0x0082C068 -> fail
- CONTROL: vt-8 dword=0x007AC9C0 vs col=0x0080E9A8 -> fail; vt-4 dword=0x0080E9A8 vs td=0x0084D6F8 -> fail
- B1 vfunc slots: 0x00477B10/0x00477B10/PASS, 0x00477C30/0x00477C30/PASS, 0x00477E10/0x00477E10/PASS, 0x00477840/0x00477840/PASS, 0x00477F10/0x00477F10/PASS
- B2 vfunc slots: 0x0042DB60/0x0042DB60/PASS, 0x0042D600/0x0042D600/PASS, 0x0042D780/0x0042D780/PASS, 0x0042D540/0x0042D540/PASS, 0x0042D880/0x0042D880/PASS
- B3 vfunc slots: 0x006C64D0/0x006C64D0/PASS, 0x006C61D0/0x006C61D0/PASS, 0x006C6350/0x006C6350/PASS, 0x006BED50/0x006BED50/PASS, 0x006C6450/0x006C6450/PASS
- B4 vfunc slots: 0x005AD610/0x005AD610/PASS, 0x005AD0F0/0x005AD0F0/PASS, 0x005AD290/0x005AD290/PASS, 0x005AC5F0/0x005AC5F0/PASS, 0x005AD350/0x005AD350/PASS
- CONTROL vfunc slots: 0x007AD690/0x007AD690/PASS, 0x007AD620/0x007AD620/PASS, 0x007AD640/0x007AD640/PASS, 0x007AD440/0x007AD440/PASS, 0x007AD460/0x007AD460/PASS
- B1 exact operand xrefs: vt-8=0 vt-4=0 col=0 td=0 vt=26 vfunc0..4=0/0/0/0/0 fake=0 DEADBEEF=0 ; metadata sum=0
- B2 exact operand xrefs: vt-8=0 vt-4=0 col=0 td=0 vt=5 vfunc0..4=0/0/0/0/0 fake=0 DEADBEEF=0 ; metadata sum=0
- B3 exact operand xrefs: vt-8=0 vt-4=0 col=0 td=0 vt=1 vfunc0..4=0/0/0/0/0 fake=0 DEADBEEF=0 ; metadata sum=0
- B4 exact operand xrefs: vt-8=0 vt-4=0 col=0 td=0 vt=1 vfunc0..4=0/0/0/0/0 fake=0 DEADBEEF=0 ; metadata sum=0
- CONTROL exact operand xrefs: vt-8=0 vt-4=0 col=0 td=0 vt=2 vfunc0..4=0/0/0/0/0 fake=0 DEADBEEF=0 ; metadata sum=0
- Self tests: tuple_arity=PASS, mapping=PASS,PASS,PASS,PASS,PASS, byte roundtrip=PASS,PASS,PASS,PASS,PASS, synthetic positive=PASS, fake negative=PASS, detail roundtrip=PASS (5 instructions), TSV agreement=PASS, positive control present=True
.text disasm_lite: 992 chunks of at most 65536 bytes at 4096-byte step, 1367002 unique instructions decoded; capstone 5.0.7 four-tuples unpacked as (addr,id,mnemonic,op_str); md.detail=True used only on individual hit instructions.
- SHA256: symbols=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, gamemd=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

## Artifacts

- verify_layout.py (this script)
- evidence.txt (full reproducible evidence)
- vtable_layout.json (machine-readable results for 5 sampled classes)

Requested turns: 80
Actual turns used: 15

