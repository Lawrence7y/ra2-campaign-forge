# R300P Card A Summary

Verdict: H2

At both decoded direct call sites of 0x7c9442 the value passed as the callee E+4 argument is the caller's own untouched incoming stack parameter (body-entry [esp+4]); neither strict ret-bounded caller body derives it locally.

## Key numbers

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- TSV lines: 1392706
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- imagebase: 0x400000
- direct calls to 0x7c9442: 2 (0x7c8e1d e820060000, 0x7c943a e803000000)
- negative control 0x7c9443: 0 decoded direct calls
- PE e8 rel32 byte-scan cross-check: 2 hits for 0x7c9442, 0 hits for 0x7c9443
- PE anchors: all 5 verified MATCH
- result.txt sha256: 4b8284df45ac8aced94e3822478aa587e6e1250d4d37405c395167fb97129f7c

## Two-caller provenance table

caller	strict body	entry-to-call rows	pushed arg instruction	depth at push	evaluated slot	source class
0x7c943a	0x7c9430..0x7c9441	3: 0x7c9430,0x7c9436,0x7c943a	0x7c9436 ff742408 push [esp+8]	4	body-entry [esp+4]	untouched entry parameter
0x7c8e1d	0x7c8e17..0x7c8e24	3: 0x7c8e17,0x7c8e19,0x7c8e1d	0x7c8e19 ff742408 push [esp+8]	4	body-entry [esp+4]	untouched entry parameter

Stack accounting: at both call sites two 4-byte pushes precede the call, so depth=8 at the call; callee 0x7c9442 E+4 (its entry [esp+4]) maps to body-entry [esp+4] of each caller, exactly the slot pushed by the second instruction.

Detailed evidence with exact decoded rows: see result.txt.

result.txt sha256: 4b8284df45ac8aced94e3822478aa587e6e1250d4d37405c395167fb97129f7c

result.txt on-disk sha256 (includes trailing hash line): 6462f8a0523cd91e227fe2183a6617c35f2ff8adbf4f19b51a0bc089bbe3895e
