# R304 Card B Summary

Verdict: H2. The call at 0x7cfbdf is the sole direct entry into 0x7cfe1c (exactly one direct call in 1392706 decoded rows), and it is gated by a register compare, not by a paired-global test.

## Evidence

- The 40-instruction window ends at the call; the immediately preceding instruction is jne 0x7cfbdd (bytes 750e, rel8 +0x0e, target 0x7cfbed). That jcc skips the call; the call is on the fall-through path taken only when cmp ebx,eax at 0x7cfbdb sets ZF.
- No ret sits between the jcc and the call; they are adjacent.
- No listed global (0xb78b8c, 0xb78b90, 0xb78b94, 0xb78b98, 0xb78b9c, 0xb78b9d) is referenced inside the 40-window. The cursor 0xb78b8c is loaded at 0x7cfb63, just before the window.
- Immediate compares in the window are cmp dword [ebx+8],0 at 0x7cfbb4 and 0x7cfbd0; the direct gate is a register compare.
- Direct calls to 0x7cfe1c: exactly 1, at 0x7cfbdf, bytes e838020000. Earlier count confirmed. Fake target 0x7cfe1d: 0 calls.
- Positive controls at 0x7cfebc (ff05948bb700) and 0x7cfe1c (a1948bb700) match PE bytes. Negative controls (fake target, fake global 0xb78b9d) are zero.

## Files

- evidence.py: this single-pass script.
- result.txt: full evidence dump with self-hash line.

TSV rows 1392706; TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
