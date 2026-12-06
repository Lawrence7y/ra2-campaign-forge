# SUMMARY A: R323G owner-global initializer hunt

Task id: R323G-CARD-A-OWNER-INIT

## Verdict

H2

The TSV corpus contains 13 exact operand references to globals
0x87cb98..0x87cba7. Of these, zero are writes to the owner
globals 0x87cb98 or 0x87cb9c. All owner-global hits are read-only
MOV instructions at 0x7d4b0f, 0x7d4b31, 0x7d5952, 0x7d5976
(0x87cb98) and 0x7d4b15, 0x7d4b37, 0x7d5958, 0x7d597c
(0x87cb9c), in unnamed bodies with no symbol anchor within 0x400 bytes.

## Discriminating observation

No named initializer-style body writes either owner global, so no
computed new/malloc/GetProcAddress/vtable value can flow from
0x87cb98/0x87cb9c into 0x87cba0/0x87cba4. Therefore there is no
new concrete upper trigger for 0x7d482c from this angle.

## Controls

PC1 known bytes: PASS
PC2 five refs: PASS
NC1 fake 0x87cba5: PASS
NC2 fake site 0x7d482d: PASS
Control total: 4/4 PASS

## Hashes

script 166d1ddffae04a13f04f0661d2341cc34c167f9a223c40cc1aff9daa6af98da8
insn.tsv 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
gamemd.exe 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
symbols.json 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
result.txt 14fe2b1742d9715b3ffc40a48bffbf1539a321df8415d5fb27ccca78cf5ad762

## Hygiene

All output LF-only, zero CR bytes, zero backticks. Static only.
