R296b Card B Summary

Write at 0x7cfb03: mov dword ptr [0xb78b90], eax
Source operand: eax (register eax)

Source-register writes to eax in the 24-row window:
- 0x7cfab2  a1948bb700  mov  eax, dword ptr [0xb78b94]  byte_dist=81
- 0x7cfabd  8d0480  lea  eax, [eax + eax*4]  byte_dist=70
- 0x7cfac0  c1e002  shl  eax, 2  byte_dist=67
- 0x7cfac5  a1908bb700  mov  eax, dword ptr [0xb78b90]  byte_dist=62
- 0x7cfadb  8b4508  mov  eax, dword ptr [ebp + 8]  byte_dist=40
- 0x7cfaef  83e814  sub  eax, 0x14  byte_dist=20
- 0x7cfb00  8b4508  mov  eax, dword ptr [ebp + 8]  byte_dist=3

Nearest preceding call: 0x7cfad6  e8b5a5ffff  call 0x7ca090  byte_dist=45

Control: positive operand substring [0xb78b90] = PASS
Control: fabricated address 0x7cfb04 row count = 0 (PASS)

Verdict: H2
Reason: multiple instructions in the window write the source register eax, so the value stored at 0x7cfb03 is not attributable to a single explicit instruction. The row at 0x7cfb00 also reloads eax from the stack slot at [ebp + 8] and is reached by conditional branches from 0x7cfa1b and 0x7cfa92 as well as fallthrough; the unconditional jump at 0x7cfafe targets 0x7cfb03 directly, so that reloaded value is not on the direct-jump path. On the direct path the value is the eax computed at 0x7cfab2 through 0x7cfac5 and possibly adjusted by the branch at 0x7cfaed and the subtraction at 0x7cfaef. The nearest call is reported above and its return is overwritten before the write.
