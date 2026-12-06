# R300 Card B: upstream callers of 0x7c8e17 and 0x7c9430

Task id: R300_CARD_B_UPSTREAM. Turns: 18. Static only; no gamemd.exe launch, no runtime value inference.

## Verdict

H3 indeterminate, qualified: the untouched entry [esp+4] forwarded by both bodies is a byte-size/count scalar. It is not an unscaled slot index (H1 not established) and not an object pointer (H2 refuted).

## Discriminating observation

0x7c8e17 and 0x7c9430 each forward their own entry [esp+4] as the second argument of 0x7c9442. 0x7c9442 compares it with -0x20 and forwards it to 0x7c946e, which compares it against global size threshold 0x87c584 and dispatches small-block vs large-block allocation. Callers materialize the value as immediate byte counts (0x124, 0x12, 0x80, 0x480, 4) or as lea eax,[n*4]. The value is never scaled into a table and never dereferenced as a base pointer with field offsets. The pointer is the returned eax, not the input.

## Direct caller counts

- 0x7c8e17: 2832 direct E8 callers; full list hash in result.txt.
- 0x7c9430: 54 direct E8 callers; all listed in result.txt.
- 0x7c9442: 2 direct E8 callers, exactly 0x7c8e1d and 0x7c943a.

## Controls

Positive index-passing: 0x5d8590 / 0x5d8730 use lea eax,[ebp*4] before the call. Genuine table indexing for contrast: mov edx,[edx+eax*4-4] at 0x5d8784. Negative immediate-passing: push 0x124 at 0x4011d0, push 4 at 0x7daa41. Fake addresses 0x7c8e18 and 0x7c9431 absent from TSV.

## Integrity

BIN_SHA256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
TSV_SHA256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV_ROWS=1392706

Full instruction-level evidence, PE byte anchors, stack accounting and TSV line citations: _r300/cardB/result.txt
