R303 CARD B SUMMARY

verdict: H2

The builder span 0x7cfe1c..0x7cfecc writes descriptor fields 0x0 and 0x4 at
0x7cfeb7 and 0x7cfeb9, and field 0xc at 0x7cfe9a. There are zero reads of
those three offsets after their writes anywhere in the span. The only
descriptor reads in the span are offset 0x10 at 0x7cfe9f, 0x7cfe80 and
0x7cfec2, plus offset 8 at 0x7cfeb3. The epilogue returns esi in eax at
0x7cfec8, so the descriptor is handed outward. H1 is not supported; H2 is.

call_into_window_count=1
global 0xb78b94 total_count=16
global 0xb78b98 total_count=13
cited_count=54 matched_count=54 mismatched_count=0
controls_total=4 passed=4 failed=0 overall=PASS
sha256 insn.tsv 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
sha256 gamemd.exe 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha256 result.txt 0da889b12d0bb7e0e708e3fdbf59a2b52d4d7f1db5b201550851645b203ec393
