R326V CARD A SUMMARY
Verdict: H1
Requested turns: 80. Actual turns: 10 tool-call turns in this session.

Corpus
TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 expected_rows 1392706 malformed 0
PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000

Counts
Predecessor scan 0x7c62d0 to 0x7c92d0 rows 3910
Window 0x7c91d0 to 0x7c92d0 rows 112
Cited rows byte-verified 582 failures 0; all predecessor rows byte-verified 3910 failures 0

Target provenance
0x7c9235 reg ecx nearest prior write 0x7c920b bytes c1e902 mnemonic shr operands ecx, 2 row_distance 21 byte_distance 42 class arith-on-reg
0x7c923c reg edi nearest prior write 0x7c9234 bytes 47 mnemonic inc operands edi row_distance 3 byte_distance 8 class arith-on-reg
0x7c9246 reg ecx nearest prior write 0x7c9235 bytes 49 mnemonic dec operands ecx row_distance 5 byte_distance 17 class arith-on-reg

Controls
bytes PASS
fake_address PASS
pe PASS
predicate_0x7c9235 PASS
predicate_0x7c923c PASS
predicate_0x7c9246 PASS
tsv PASS
CR bytes in result.txt 0; backtick characters in result.txt 0

Scope: static instruction evidence only. No runtime claim, no object identity, no claim about values outside the scanned range.
