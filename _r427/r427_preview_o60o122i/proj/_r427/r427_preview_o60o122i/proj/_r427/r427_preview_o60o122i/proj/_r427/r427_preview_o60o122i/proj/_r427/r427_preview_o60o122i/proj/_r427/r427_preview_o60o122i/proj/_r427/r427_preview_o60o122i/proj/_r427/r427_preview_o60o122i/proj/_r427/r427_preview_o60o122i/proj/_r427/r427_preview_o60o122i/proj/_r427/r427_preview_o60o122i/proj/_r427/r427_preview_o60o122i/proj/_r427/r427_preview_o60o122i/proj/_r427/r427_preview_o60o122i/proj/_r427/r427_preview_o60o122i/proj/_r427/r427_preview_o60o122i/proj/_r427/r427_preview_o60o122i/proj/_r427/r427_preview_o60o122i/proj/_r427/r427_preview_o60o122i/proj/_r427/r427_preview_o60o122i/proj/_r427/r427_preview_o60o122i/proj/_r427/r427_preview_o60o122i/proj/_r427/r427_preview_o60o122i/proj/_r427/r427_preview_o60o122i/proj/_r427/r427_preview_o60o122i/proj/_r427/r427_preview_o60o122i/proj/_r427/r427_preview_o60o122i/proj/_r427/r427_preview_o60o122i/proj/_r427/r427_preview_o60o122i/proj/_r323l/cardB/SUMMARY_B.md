R323L CARD B SUMMARY
task_id: r323l_b
verdict: H1
controls: 5/5 PASS
body A 0x595674-0x59570b install 0x5956cb vtable 0x7ed8e4: 55 rows, 4 calls, 1 push-imms >=0x800000, stack offsets none
body B 0x5c1004-0x5c102d install 0x5c1024 vtable 0x7ee258: 24 rows, 1 calls, 0 push-imms >=0x800000, stack offsets 0x8,0xc
body C 0x5c1030-0x5c1087 install 0x5c1067 vtable 0x7ee258: 34 rows, 4 calls, 0 push-imms >=0x800000, stack offsets 0xc,0x14
qualifying_pairs: A-B,A-C,B-C
tsv_sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
pe_sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
symbols_sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
script_sha256: 3fb971e06762930b64560f6f0d364dec3ce89c96a71cdd5b0ec73317f9d064d1
report_cr_count: 0
report_backtick_count: 0
No runtime claims; no class identity beyond the two named vtable anchors.
