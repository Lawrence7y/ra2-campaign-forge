# R300J Card B Summary

Verdict: H2.

Evidence file: _r300j/cardB/result.txt
Evidence script: _r300j/cardB/evidence.py
Requested turns: 80. Actual turns: 8.

Inputs:
TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706, parsed 1392706, skipped 0.
PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, image base 0x400000.

Question result:
The 0x7c8e1d caller is a six-row strict ret-bounded body from 0x7c8e17 through 0x7c8e24, 14 summed bytes:
0x7c8e17 6a01 push 1
0x7c8e19 ff742408 push dword ptr [esp + 8]
0x7c8e1d e820060000 call 0x7c9442
0x7c8e22 59 pop ecx
0x7c8e23 59 pop ecx
0x7c8e24 c3 ret

The size argument is not an array-derived local or a bounded-allocation global. The call consumes two stack arguments: literal 1 and dword ptr [esp + 8], which is the caller's dword [esp + 4] forwarded through this thunk. The raw five-byte call encoding is e820060000: rel32 0x620, source 0x7c8e1d plus 5 plus 0x620 equals 0x7c9442. TSV operand and bytes both cross-check.

After the call, the strict body has only pop ecx, pop ecx and ret: zero reads or writes of eax, zero null tests, zero moves of eax to memory, zero indexed addressing, and zero scale-1/2/4/8 arithmetic. The returned pointer is not stored as an array element or object field in this body. The next function at 0x7c8e25 is a different body and is not attributed to the caller.

Counts in the strict body: 0xb782c4 = 0, 0xb782c8 = 0, 0xb78bc0 = 0, 0xb78bbc = 0, fake global 0xb782c5 = 0, dword ptr memory destination receiving eax = 0, scale index rows = 0. Mnemonics: push 2, call 1, pop 2, ret 1.

Raw-rel32 E8 census: 2 in-edges to 0x7c9442 from 0x7c8e1d bytes e820060000 and 0x7c943a bytes e803000000, with TSV agreement. Fake target 0x7c9443 has zero in-edges in both PE raw scan and TSV.

Controls:
Positive push at 0x7c9430 bytes ff35c482b700 operand dword ptr [0xb782c4], present.
Positive internal edge at 0x7c943a bytes e803000000 to 0x7c9442, present.
Positive comparison at 0x7d1059 bytes 833dc482b70000 operand dword ptr [0xb782c4], 0, present.
Negative fake target 0x7c9443 edges 0.
Negative fake global 0xb782c5 hits 0.
Result file CR bytes 0 and backticks 0.

Conclusion: H1 is contradicted. There is a genuine second direct E8 caller, but its body is a thin size-forwarding thunk and does not consume the returned pointer as an array element or field store. The second-independent-consumer reading as stated in H1 is refuted.

No gamemd launch, no whole-text detail disassembly, no writes outside _r300j/cardB.
