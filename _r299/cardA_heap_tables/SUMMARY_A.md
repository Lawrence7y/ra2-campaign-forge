# R299-A SUMMARY

Verdict: **HEAP_TABLE_VERDICT STRIDE_DESCRIPTOR_ARRAY**

H1 confirmed: 0xb78b94 is a descriptor count; 0xb78b98 is the array base; elements are 0x14-byte records with the handle/allocation field at +0xc. 0x7cf77f initializes (HeapAlloc 0x140 bytes, 16 descriptors), 0x7cf77f/0x7cf768 initialize globals, and 0x7cf6ed/0x7cf7bd/0x7cf7e8 consume the table. Allocation span is bounded by 0x100000.

## Evidence (exact bodies, reference table, counts, controls)

See `result.txt` for all seven ret-bounded bodies with per-address PE byte check, the whole-TSV global reference table, E8 caller counts, IAT mapping, and controls.

## Key numbers

- cited addresses checked against PE: 362; mismatches: 0
- controls: ALL_PASS
- direct E8 callers: 0x7cf6b1=1, 0x7cf6ed=0, 0x7cf762=0, 0x7cf768=0, 0x7cf77f=1, 0x7cf7bd=3, 0x7cf7e8=3, 0x7cf7be=0
- IAT: 0x7e1278=KERNEL32.dll!HeapAlloc; 0x7e1290=KERNEL32.dll!VirtualFree; 0x7e1298=KERNEL32.dll!HeapCreate; 0x7e1190=KERNEL32.dll!HeapDestroy; 0x7e127c=KERNEL32.dll!HeapFree

## SHA256

- binary: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- tsv: `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`
- symbols: `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`
- script: `b04b00a3341a32154b632052318fa758cda0ce0a5180e85d9cc4129f446c19e9`
- result: `23c56eb287c4a4c618b03b8d3cfe1333533ba58c9f3c5507b6708f97df7b2003`
