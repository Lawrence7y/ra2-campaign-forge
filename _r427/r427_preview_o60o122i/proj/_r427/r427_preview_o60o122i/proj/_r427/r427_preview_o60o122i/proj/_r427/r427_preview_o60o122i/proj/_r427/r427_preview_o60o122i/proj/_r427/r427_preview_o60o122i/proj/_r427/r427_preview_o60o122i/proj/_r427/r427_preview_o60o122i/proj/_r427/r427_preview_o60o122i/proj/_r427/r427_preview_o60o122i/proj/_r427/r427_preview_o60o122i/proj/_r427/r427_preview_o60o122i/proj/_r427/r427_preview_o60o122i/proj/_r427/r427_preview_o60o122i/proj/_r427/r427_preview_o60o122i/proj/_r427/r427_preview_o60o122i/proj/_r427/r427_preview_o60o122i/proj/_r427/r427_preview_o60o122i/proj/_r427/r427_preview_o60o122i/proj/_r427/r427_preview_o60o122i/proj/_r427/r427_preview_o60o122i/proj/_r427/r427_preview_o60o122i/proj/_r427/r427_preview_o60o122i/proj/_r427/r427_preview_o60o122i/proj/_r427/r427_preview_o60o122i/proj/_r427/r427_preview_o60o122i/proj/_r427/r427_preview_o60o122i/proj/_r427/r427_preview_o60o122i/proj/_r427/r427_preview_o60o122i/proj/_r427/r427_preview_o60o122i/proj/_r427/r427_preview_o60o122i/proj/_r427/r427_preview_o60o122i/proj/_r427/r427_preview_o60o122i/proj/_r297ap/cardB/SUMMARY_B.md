R297AP CARD B SUMMARY
Verdict F: H1
Verdict N: H1
Reason F: decoded rel8 jne at 0x6d1779 enters 0x6d17b1 from body 0x6d1770 and crosses ret 0x6d17ae
Reason N: same decoded edge enters 0x6d17b1 from body 0x6d176e and remains cross body
Alternate nop inclusive convention changes verdict: no
Decoded edges into 0x6d1770: zero under F and N
Decoded edges into 0x6d17b1: one rel8 jne at 0x6d1779 under F and N
E8 and E9 decoded edges into either body start: zero
Fallthrough into 0x6d1770 from 0x6d176f is a nop gap artifact under F and nop body adjacency under N
Fallthrough into 0x6d17b1 from 0x6d17ae is suppressed because predecessor is ret
Operand token hits for 0x6d1770: zero
Operand token hits for 0x6d17b1: one at 0x6d1779 and it is decoded, not token only
Positive control: pass
Negative control 0x6d1771: pass with zero decoded edges and zero token hits
TSV rows: 1392706
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
result.txt sha256: cea00d115a426fdb250234a01400359e93e19e594cb30dcd4b34fbffdbfdbe77
All deliverables are LF with zero CR bytes and zero backtick characters
