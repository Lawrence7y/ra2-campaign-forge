# R354 Card B Summary

Verdict: H2

Requested turns: 80. Actual executor turns used at summary write: 11. No overtime.

## Hashes and controls

TSV_SHA256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE_SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
TSV physical lines 1392706, parse failures 0, expected row count match PASS.
Hash check PASS for both TSV and PE.
PE and TSV byte agreement over 0x7ca1d0 through 0x7ca220: PASS with 82 emitted bytes and 0 failures.
Fake controls: PASS with 4 flagged-plus-one negative controls and 6 candidate-plus-one negative controls, all requiring no exact corpus row.

## Exact byte table

The complete 0x7ca1d0 through 0x7ca220 byte-by-byte PE and TSV table is in result.txt, Section 3. The key boundary bytes are:

0x7ca1d8 232 e8 232 e8 0x7ca1d8 PASS .text
0x7ca1dc 240 f0 240 f0 0x7ca1d8 PASS .text
0x7ca1e0 252 fc 252 fc 0x7ca1dd PASS .text
0x7ca1e4 16 10 16 10 0x7ca1e4 PASS .text
0x7ca1e8 139 8b 139 8b 0x7ca1e4 PASS .text
0x7ca1f0 138 8a 138 8a 0x7ca1f0 PASS .text
0x7ca1fc 138 8a 138 8a 0x7ca1fc PASS .text
0x7ca210 138 8a 138 8a 0x7ca210 PASS .text

## Candidate resolution table

Candidate interpretation follows the card exactly: for each flagged address, interpret the first four or eight bytes as little-endian absolute addresses.

Flag       Width  Candidate  InExec  ExactCorpusRow  ReleaseFamily
0x7ca1e8 4 NA NONE NO NO
0x7ca1f0 4 0x68a NO NO NO
0x7ca1f0 8 0x68a NO NO NO
0x7ca1fc 4 0x68a NO NO NO
0x7ca1fc 8 0x68a NO NO NO
0x7ca210 4 0x68a NO NO NO
0x7ca210 8 0x68a NO NO NO

At 0x7ca1e8 the available bytes decode as code bytes of the exact corpus row 8b45085e, not as a table row; no candidate is produced there.
At 0x7ca1f0, 0x7ca1fc and 0x7ca210 the four-byte and eight-byte interpretations both give 0x68a. This is not inside a PE executable section and has no exact corpus row.

## Real table slot resolution from the same PE evidence

The indirect jump rows inside the 0x7ca090 body use table bases 0x7ca0f0, 0x7ca16c, 0x7ca1d8 and 0x7ca1e8. Reading those slots from the PE gives 12 exact corpus rows and zero release-family rows:

0x7ca0f0 1 0x7ca0f4 00a17c00 0x7ca100 YES NO NO
0x7ca0f0 2 0x7ca0f8 2ca17c00 0x7ca12c YES YES NO
0x7ca0f0 3 0x7ca0fc 50a17c00 0x7ca150 YES YES NO
0x7ca16c 0 0x7ca16c cfa17c00 0x7ca1cf YES YES NO
0x7ca16c 1 0x7ca170 bca17c00 0x7ca1bc YES YES NO
0x7ca16c 2 0x7ca174 b4a17c00 0x7ca1b4 YES YES NO
0x7ca16c 3 0x7ca178 aca17c00 0x7ca1ac YES YES NO
0x7ca16c 4 0x7ca17c a4a17c00 0x7ca1a4 YES YES NO
0x7ca16c 5 0x7ca180 9ca17c00 0x7ca19c YES YES NO
0x7ca16c 6 0x7ca184 94a17c00 0x7ca194 YES YES NO
0x7ca16c 7 0x7ca188 8ca17c00 0x7ca18c YES NO NO
0x7ca1d8 0 0x7ca1d8 e8a17c00 0x7ca1e8 YES NO NO
0x7ca1d8 1 0x7ca1dc f0a17c00 0x7ca1f0 YES YES NO
0x7ca1d8 2 0x7ca1e0 fca17c00 0x7ca1fc YES YES NO
0x7ca1d8 3 0x7ca1e4 10a27c00 0x7ca210 YES YES NO

The four slots at 0x7ca1d8 resolve to 0x7ca1e8, 0x7ca1f0, 0x7ca1fc and 0x7ca210. The first value does not have an exact corpus row; the other three do. These values are table entries, not direct branch operands in an E8 row.

## Release-family check

Release family: 0x7cf7e8, 0x7c93e8, 0x7cd9f5, 0x7cda56.
Exact candidate rows in release family: 0.
Exact real-table-target rows in release family: 0.
No exact release-family row is present among the resolved candidates or the real table targets.

## Calls and references

Whole-corpus E8 call rows targeting any resolved candidate: 0. Zero means no such row exists in the corpus.
Body rows whose jmp or call operand names a flagged data address:

0x7ca0e4 ff248de8a17c00 jmp dword ptr [ecx*4 + 0x7ca1e8] 0x7ca1e8
0x7ca0c5 ff2495d8a17c00 dword ptr [edx*4 + 0x7ca1d8]
0x7ca0e4 ff248de8a17c00 dword ptr [ecx*4 + 0x7ca1e8]
0x7ca0ec ff248d6ca17c00 dword ptr [ecx*4 + 0x7ca16c]
0x7ca122 ff2495d8a17c00 dword ptr [edx*4 + 0x7ca1d8]
0x7ca148 ff2495d8a17c00 dword ptr [edx*4 + 0x7ca1d8]
0x7ca162 ff2495d8a17c00 dword ptr [edx*4 + 0x7ca1d8]
0x7ca1cf ff2495d8a17c00 dword ptr [edx*4 + 0x7ca1d8]

The only such reference is the indirect jmp dword ptr [ecx*4 + 0x7ca1e8] at 0x7ca0e4.

## Verdict basis

All controls pass. The four card-mandated flagged-address byte interpretations do not resolve to release-family rows. The actual PE table bases resolve to 12 exact internal corpus addresses and zero release-family addresses. The linear E8 bytes at 0x7ca1d8 are a data table, and the evidence does not show a branch into the release family. This supports H2, internal-only path.
No runtime claim is made. No claim is made that any branch is taken.

