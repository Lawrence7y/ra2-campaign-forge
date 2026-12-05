# R363 Card A report

VERDICT: H0

Reason: None of the sampled non-Blitter classes realizes the conventional layout: vt-8 != col_va and vt-4 != type_descriptor_va for every class, with zero exact operand xrefs to vt-8/vt-4/col_va/type_descriptor_va.

## Exact observed numbers

- Selection: 988 classes total, 110 Blitter-excluded, 34 invalid-VA, 0 unmapped, 844 qualifying; lexicographic first is ?$CComObject@VCChatEventSink@@@ATL (R362 control).
- Candidates after the R362 name: A1=?$CComObject@VCDownloadEventSink@@@ATL, A2=?$CComObject@VCNetUtilEventSink@@@ATL, A3=?$DynamicVectorClass@G
- Sampled: A1 (vt=0x007F78E4 col=0x0080E9A8 td=0x0084D6F8, .rdata, off=0x003F78E4), A2 (vt=0x007F766C col=0x0080E690 td=0x0084A7E0, .rdata, off=0x003F766C), A3 (vt=0x007E3844 col=0x007FBD48 td=0x00818888, .rdata, off=0x003E3844), CONTROL (vt=0x007F76B4 col=0x0080E750 td=0x0084A8C8, .rdata, off=0x003F76B4)
- A1: vt-8 dword=0x007AC9C0 vs col=0x0080E9A8 -> fail; vt-4 dword=0x0080E9A8 vs td=0x0084D6F8 -> fail
- A1 vfunc slots: 0x007AD690/0x007AD690/PASS, 0x007AD620/0x007AD620/PASS, 0x007AD640/0x007AD640/PASS, 0x007AD440/0x007AD440/PASS, 0x007AD460/0x007AD460/PASS
- A1 exact operand xrefs: vt-8=0 vt-4=0 col=0 td=0 vt=2 vfunc0..4=0/0/0/0/0 fake=0 DEADBEEF=0 ; metadata sum=0
- A2: vt-8 dword=0x00000000 vs col=0x0080E690 -> fail; vt-4 dword=0x0080E690 vs td=0x0084A7E0 -> fail
- A2 vfunc slots: 0x007AC870/0x007AC870/PASS, 0x007AC800/0x007AC800/PASS, 0x007AC820/0x007AC820/PASS, 0x007A40F0/0x007A40F0/PASS, 0x007A3100/0x007A3100/PASS
- A2 exact operand xrefs: vt-8=0 vt-4=0 col=0 td=0 vt=2 vfunc0..4=0/0/0/0/0 fake=0 DEADBEEF=0 ; metadata sum=0
- A3: vt-8 dword=0x0042D5F0 vs col=0x007FBD48 -> fail; vt-4 dword=0x007FBD48 vs td=0x00818888 -> fail
- A3 vfunc slots: 0x0042DC00/0x0042DC00/PASS, 0x0042D8B0/0x0042D8B0/PASS, 0x0042DA30/0x0042DA30/PASS, 0x0042D5A0/0x0042D5A0/PASS, 0x0042DAE0/0x0042DAE0/PASS
- A3 exact operand xrefs: vt-8=0 vt-4=0 col=0 td=0 vt=3 vfunc0..4=0/0/0/0/0 fake=0 DEADBEEF=0 ; metadata sum=0
- CONTROL: vt-8 dword=0x00000000 vs col=0x0080E750 -> fail; vt-4 dword=0x0080E750 vs td=0x0084A8C8 -> fail
- CONTROL vfunc slots: 0x007AC700/0x007AC700/PASS, 0x007AC690/0x007AC690/PASS, 0x007AC6B0/0x007AC6B0/PASS, 0x007A41C0/0x007A41C0/PASS, 0x007A4C10/0x007A4C10/PASS
- CONTROL exact operand xrefs: vt-8=0 vt-4=0 col=0 td=0 vt=2 vfunc0..4=0/0/0/0/0 fake=0 DEADBEEF=0 ; metadata sum=0
- Self tests: mapping=PASS,PASS,PASS,PASS, byte roundtrip=PASS,PASS,PASS,PASS, synthetic positive=PASS, fake negative=PASS, detail roundtrip=PASS (4 instructions), TSV agreement=PASS
.text disasm_lite: 62 chunks of 65536 bytes, 1150117 instructions decoded; md.detail=True used only on individual hit instructions.
- SHA256: symbols=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, gamemd=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

## Artifacts

- verify_layout.py (this script)
- evidence.txt (full reproducible evidence)
- vtable_layout.json (machine-readable results for all 4 sampled classes)

Requested turns: 80
Actual turns used: 7

