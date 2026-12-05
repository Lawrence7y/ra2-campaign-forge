# Card A Summary

verdict=H3

Strict body decoded row counts: 0x007d482c=105, 0x007d4975=57, 0x007d58f0=102
Strict body first ret boundary found: 0x007d482c=True, 0x007d4975=True, 0x007d58f0=True
Strict global-ref rows: 7
Strict vptr-write candidate rows: 0
Strict address-ref rows: 84
Symbols matched: 4174
Strict vptr named hits: 0
Strict ref named hits: 0
Indirect named symbol addresses: 1285

PE anchors:
label=global_anchor addr=0x0087cb90 file_offset=0x0047cb90 dwords_le=00000008 00000000 00000003 00000007 00000078 0000000a 00000002 007f9bec 00000008 007f9bc0 00000009 007f9b94 0000000a 007f9b70 00000010 007f9b44
label=positive_control_vptr addr=0x00595cf4 file_offset=0x00195cf4 dwords_le=182444c7 007ed94c 2c2444c7 0000000a 00014068 2444c700 0000002c 3101e800 c4830023 56f08b04 82bb0c68 0815ff00 8b007e12 ffff83f8 00c7840f 448b0000

PE string matches: 0
Positive control global 0x87cba0 ref rows: 2
Positive control vptr filter rows for 0x595cf4: 1
Negative control note: fake addresses 0x7d482d and 0x7d58f1 each have one decoded TSV row (mov ebp, esp), so the fake-address negative control fails as emitted.
Symbols schema note: RTTI classes are keyed under classes with hexadecimal string addresses in type_descriptor_va, col_va and vtable_va.
Negative controls exact addr rows: 0x0087cba1=0, 0x0087cba3=0, 0x007d482d=1, 0x007d4976=0, 0x007d58f1=1

Hashes:
tsv_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
symbols_sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
script_sha256=8814b44727b6e447960cad44be62544a99e38c395cc008f64837c905cc0878d4
tsv_physical_lines=1392706 expected=1392706

Requested turns: 80
Actual turns at evidence generation: 13

PE anchor note: at file offset 0x0047cb90 the actual dwords are 00000008 00000000 00000003 00000007 00000078 0000000a; the prior card text value 0x120 was not present in this raw file anchor.

Verdict basis: H1 requires a strict-body decoded vptr write to an RTTI-backed named descriptor. H2 requires no RTTI-backed naming in any strict body and no indirect candidate. H3 covers candidates that are not tied by a strict-body decoded operand.
