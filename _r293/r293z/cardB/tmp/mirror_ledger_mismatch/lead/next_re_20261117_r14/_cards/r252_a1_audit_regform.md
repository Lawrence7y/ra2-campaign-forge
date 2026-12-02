# R252-A1 audit card: verify or refute the register-form vptr claim

Read-only auditor. Write ONLY under /home/t628/projects/ra2-campaign-forge/_r252_r17/a1/.
Do not modify any ledger, any _r25*/m file, or the binary. No backticks in any file you write.

## Environment
- Binary /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, PE32 i386, sha256 must
  equal 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Verify it first.
- python3 with capstone and pefile installed. Library prelude giving the class/vtable tables:
    import sys
    sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
    from m1_common import *
  VTS maps a column VA to a list of vtable VAs. COLS[c] has td (type descriptor VA) and mdisp
  (object displacement). nm(td) gives the C++ class name. There are 1214 vtable positions over
  954 classes.
- .text starts at VA 0x401000, virtual size 4060045, raw offset from pefile.
- Known-good reference count: a dense byte-wise resume with 16-byte sliding windows and
  disasm_lite yields exactly 1394161 instructions covering 4063093 bytes. Use the same method.

## Claims to audit (each is falsifiable; report CONFIRMED or REFUTED with your own numbers)
1. A census that matches only  mov dword ptr [base+disp], imm32  where imm32 is a vtable VA
   finds 5729 stores: 4051 with an object base register (eax ebx ecx edx esi edi), 1337 with a
   stack base (esp ebp), 341 absolute (modrm mod00 rm101). Under that census, 1212 of the 1214
   vtable positions are installed somewhere and 2 are not: 0x7f7a1c and 0x7f7aec.
2. Those 2 positions ARE installed, but through a register: at 0x7b19c8 the instruction
   mov edx, 0x7f7a1c is followed by mov dword ptr [esi + 0x08], edx at 0x7b19de (and again at
   [esi+0x20] 0x7b19f3 and [esi+0x38] 0x7b1a0e). Similarly 0x7b2dba mov edx, 0x7f7aec is
   followed by mov dword ptr [esi + 0x3f338], edx at 0x7b2ddd. Verify these exact addresses and
   byte encodings yourself.
3. Extending the census with local register tracking inside one uninterrupted instruction run
   (a register is tainted while it holds a vtable VA; taint is killed by any write to it; taint
   does not cross a gap where decoding had to skip a byte) yields 456 additional register-form
   stores over 47 distinct vtable VAs, and then every one of the 1214 positions is installed:
   954 classes with every position installed, 0 classes with none, 0 partial.
4. The register-form stores are concentrated in a few constructors. Report the distinct load
   sites (the mov reg,imm32 address) for the 47 VAs and the number of stores per load site.

## Independent checks you must run (same command output)
- C1 positive: raw bytes.find of the 4-byte little-endian form of 0x7f7a1c in .text must find
  exactly 1 occurrence at file offset corresponding to VA 0x7b19c9.
- C2 negative: take 200 random 32-bit values that are NOT vtable VAs; run the same taint
  machinery on synthetic instructions mov reg,<value> ; mov [esi+8],reg and assert 0 of them
  are attributed to a vtable position.
- C3 the total instruction count from your own dense decode must be within 1 percent of 1394161.
- C4 disassemble the 32 bytes starting at 0x7b19c0 and at 0x7b2db0 and paste the instruction
  listing with byte columns; state whether the byte sequences in claim 2 appear verbatim.
- C5 adversarial: is 0x7b19de's store really storing the value 0x7f7a1c, or could edx have been
  overwritten between 0x7b19c8 and 0x7b19de? Enumerate every instruction in that interval and
  say whether any writes edx.

## Hard constraints
- NEVER call md.disasm() with detail=True over a large buffer. disasm_lite with 16-byte sliding
  windows only.
- Every command needs a timeout. Report real elapsed time.
- Output all numbers as JSON at _r252_r17/a1/audit.json, and print the same numbers.
- If any claim is REFUTED, say so plainly and give the number you got instead. Do not soften.
