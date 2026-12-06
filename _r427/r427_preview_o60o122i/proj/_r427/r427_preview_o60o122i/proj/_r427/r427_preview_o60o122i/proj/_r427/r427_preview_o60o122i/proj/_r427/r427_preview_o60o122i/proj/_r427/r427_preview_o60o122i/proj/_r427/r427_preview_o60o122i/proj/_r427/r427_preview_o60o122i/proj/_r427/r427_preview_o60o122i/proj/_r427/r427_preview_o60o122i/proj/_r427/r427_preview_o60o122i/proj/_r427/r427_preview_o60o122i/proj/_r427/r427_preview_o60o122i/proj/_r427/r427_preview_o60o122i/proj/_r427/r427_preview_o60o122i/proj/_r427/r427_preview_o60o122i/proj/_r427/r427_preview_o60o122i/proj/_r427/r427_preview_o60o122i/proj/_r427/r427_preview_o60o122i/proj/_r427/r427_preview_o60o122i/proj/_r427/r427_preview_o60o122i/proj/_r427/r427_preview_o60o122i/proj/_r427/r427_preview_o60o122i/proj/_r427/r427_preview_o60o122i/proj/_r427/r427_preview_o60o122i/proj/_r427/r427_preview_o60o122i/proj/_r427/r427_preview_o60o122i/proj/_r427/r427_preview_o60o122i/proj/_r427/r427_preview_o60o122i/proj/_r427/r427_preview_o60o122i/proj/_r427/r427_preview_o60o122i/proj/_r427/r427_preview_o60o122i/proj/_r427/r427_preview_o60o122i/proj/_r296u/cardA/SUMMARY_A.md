S296U-R28-A SUMMARY (role=exec, family=hy4)

VERDICT: H2 CONFIRMED

Bridge 0x7c9442 is NOT a private single-caller helper. It has exactly 2 decoded direct E8 callers, and its 16-instruction ret-bounded body is a shared retry/allocation bridge that selects between 0x7c946e and 0x7d06e8 using both stack arguments while reusing caller dword X.

== DIRECT CALL SITE CENSUS (decoded E8/E9 rel32 target == 0x7c9442) ==
HIT COUNT = 2 (fake target 0x7c9443 = 0 hits, negative control OK)

Hit 1: address 0x7c8e1d, bytes e820060000, mnem call, operands 0x7c9442, computed target 0x7c9442
  This is the known thunk 0x7c8e17: pushes literal 1 at 0x7c8e17 (6a01) and caller dword X at 0x7c8e19 (ff742408 push dword ptr [esp+8]), then calls bridge at 0x7c8e1d. Nearest preceding ret 0x7c8e16; following ret 0x7c8e24.

Hit 2: address 0x7c943a, bytes e803000000, mnem call, operands 0x7c9442, computed target 0x7c9442
  ADDITIONAL direct caller at 0x7c9430: pushes dword ptr [0xb782c4] at 0x7c9430, pushes caller dword X at 0x7c9436 (ff742408 push dword ptr [esp+8]), then calls bridge at 0x7c943a. Its first argument is literal 0 (pushed at 0x7c9420 in the preceding routine), not literal 1. Nearest preceding ret 0x7c942f; following ret 0x7c9441.

Both call bytes and computed targets agree with the TSV decoded operands. E8/E9 decoded rows scanned: 71538 out of 1392706 TSV rows.

== BODY (0x7c9442 .. first ret at 0x7c946d, 16 instructions) ==
007c9442 837c2404e0   cmp dword ptr [esp+4], -0x20
007c9447 7722         ja 0x7c946b
007c9449 ff742404     push dword ptr [esp+4]
007c944d e81c000000   call 0x7c946e
007c9452 85c0         test eax, eax
007c9454 59           pop ecx
007c9455 7516         jne 0x7c946d
007c9457 39442408     cmp dword ptr [esp+8], eax
007c945b 7410         je 0x7c946d
007c945d ff742404     push dword ptr [esp+4]
007c9461 e882720000   call 0x7d06e8
007c9466 85c0         test eax, eax
007c9468 59           pop ecx
007c9469 75de         jne 0x7c9449
007c946b 33c0         xor eax, eax
007c946d c3           ret

Body argument usage (exact counts):
  [esp+4] references = 3 (0x7c9442 cmp, 0x7c9449 push, 0x7c945d push) -> caller dword X is read and reused across both call sites.
  [esp+8] references = 1 (0x7c9457 cmp dword ptr [esp+8], eax) -> flag argument is compared against the eax result of 0x7c946e to select the retry path.
  Direct call target count = 2: 0x7c946e x1, 0x7d06e8 x1. Indirect calls = 0.
  Ret-bounded body ret bytes = c3 at 0x7c946d.

== PE ANCHORS (ImageBase 0x400000; .text VA 0x1000, RAWPTR 0x1000) ==
0x7c9442: rva 0x3c9442, file offset 0x3c9442, bytes 837c2404e07722ff742404e81c000000
0x7c941f: rva 0x3c941f, file offset 0x3c941f, bytes 566a00ff359c8bb700ff157c127e005e
0x7c945d: rva 0x3c945d, file offset 0x3c945d, bytes ff742404e88272000085c05975de33c0
Address+1 negative controls all differ from aligned bytes (e.g. 0x7c9442+1 begins 7c2404e0..., 0x7c941f+1 begins 6a00ff35..., 0x7c945d+1 begins 742404e8...). TSV anchor 0x7c941f = 56, 0x7c9420 = 6a00 (differ).

== CONTROLS ==
Positive: E8 at 0x7c8e1d bytes e820060000 target 0x7c9442 -> MATCH. Body ret c3 -> MATCH.
Negative: fake target 0x7c9443 -> 0 decoded calls; address+1 bytes differ -> OK.
Hashes: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (match, 1392706 rows). PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (match). Result text sha256 64e52ed9ab8cfb6b11500495247083cae498ac4b13404a4cfb87a6cffe6d4bcb.

== SCOPE NOTE ==
All conclusions are static: decoded call-site census, byte anchors and body operand sequence only. No inference about runtime allocation success, object identity or heap state; those belong to win-main dynamic tasks. No gamemd.exe launch, no whole-.text detail disassembly, single streaming pass over insn.tsv plus bounded PE seeks.

Requested turns: 80. Actual turns used by this executor: 12 (1 inspection, 3 format-check, 1 script write, 3 bug fixes with reruns, 1 final verification, 1 summary write, plus tool-result turns). Delivered before budget.
