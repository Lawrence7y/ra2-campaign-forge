# R295 Round6 Card B Summary

## Verdict: independent confirmation YES

An independent method confirms that the saved-edx-derived esi operand at 0x5d7590 feeds both callees, and that the two callees have distinguishable static roles. All claims are static; no runtime identity is asserted.

## Task 1 - raw rel32 call decode

At 0x5d766b the raw bytes are e820f7f4ff, rel32 is -723168 decimal, and 0x5d766b + 5 + rel32 is 0x526d90.
At 0x5d76a9 the raw bytes are e85215f5ff, rel32 is -715438 decimal, and 0x5d76a9 + 5 + rel32 is 0x528c00.
Only little-endian signed rel32 arithmetic over file bytes was used, with no decoder.

## Task 2 - esi def-use between the two pushes

Detail decode of 0x5d7655 through 0x5d76b2 inclusive found one esi write before both pushes at 0x5d7655 (mov esi from the saved slot), two push esi uses at 0x5d7662 and 0x5d76a1, and zero esi writes strictly between them. The next esi write is at 0x5d76b2, after both calls. A single esi value therefore reaches both callees. The full instruction table is in result.txt.

## Task 3 - callee bounds and byte-anchored E8 recount

Forward disasm_lite scanning to the first ret gives 0x526d90 ending at 0x526e6f with 84 instructions, and 0x528c00 ending at 0x528dbd with 146 instructions. Both instruction counts match card A exactly. A byte-anchored pass over each bounded body, confirming every raw 0xE8 byte with an independent disasm_lite call decode, found 6 direct E8 calls in 0x526d90 and 11 in 0x528c00, also matching card A. Targets are listed in result.txt.

## Task 4 - ret widths and stack arguments

0x526d90 ends with ret 0xc, so the callee pops 12 bytes and was written for at least 3 dword stack arguments. The caller makes exactly 3 pushes before that call. 0x528c00 ends with ret 0x10, so the callee pops 16 bytes and was written for at least 4 dword stack arguments. The caller makes exactly 4 pushes before that call. Both inferences are consistent with the caller. Distinct instruction totals, distinct direct-call counts, and distinct stdcall cleanup widths support distinguishable static roles: an enumeration-like routine versus a string-retrieval-like routine.

## Task 5 - controls

Positive rel32 at 0x5d766b yields 0x526d90: PASS. Positive prologue check at 0x5d7590 compares actual bytes with 81ec14010000; see result.txt for the actual bytes and verdict. Negative corrupt rel32 00000000 at 0x5d766b yields 0x5d7670, not 0x526d90: PASS. Fabricated function 0x59999999 maps outside raw .text and yields zero decoded instructions: PASS.

## Hashes and artifacts

PE sha256, script sha256, output body sha256 and all counts are printed in result.txt. Raw output is _r295/round6/b/result.txt. No backticks appear in this summary.

DONE
