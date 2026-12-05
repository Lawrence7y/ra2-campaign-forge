# R362 Card A report

VERDICT: H0

Reason: At the chosen non-Blitter vtable neither vt-8 equals col_va nor vt-4 equals type_descriptor_va, and no coherent exact-operand xref pattern supports the conventional metadata layout.

## Exact observed numbers

- Chosen class: ?$CComObject@VCChatEventSink@@@ATL (kind V)
- Selection: 844 non-Blitter records with valid VAs and mapped vtable; first ten names listed in evidence.txt
- col_va=0x0080E750, type_descriptor_va=0x0084A8C8, vtable_va=0x007F76B4, section=.rdata, file offset=0x003F76B4
- vt-8 dword=0x00000000 equals col_va: False
- vt-4 dword=0x0080E750 equals type_descriptor_va: False
- vfunc slots 0..4: 0x007AC700/0x007AC700/PASS, 0x007AC690/0x007AC690/PASS, 0x007AC6B0/0x007AC6B0/PASS, 0x007A41C0/0x007A41C0/PASS, 0x007A4C10/0x007A4C10/PASS
- Exact operand xref counts: vt-8=0, vt-4=0, col_va=0, type_descriptor_va=0, vtable_va=2, fake=0, positive vt+24=0, negative 0xDEADBEEF=0
- Self tests: mapping=PASS, byte roundtrip=PASS, targeted detail=PASS
- SHA256: symbols=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, gamemd=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

## Artifacts

- verify_layout.py (this script)
- evidence.txt (full reproducible evidence)
- vtable_layout.json (machine-readable results)

Requested turns: 80
Actual turns used: 11

