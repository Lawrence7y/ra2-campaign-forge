# R252-E1 exec card: vptr-in-register constructor trail

You are a read-only static-analysis executor on t628 (Linux x86_64). Do not write to any
ledger file. Write ONLY under /home/t628/projects/ra2-campaign-forge/_r252_r17/e1/.

## Environment facts (already established, do not re-derive)
- Binary: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe (PE32 i386, image base 0x400000).
- .text section: VA starts 0x401000, virtual size 4060045 bytes, raw file offset given by
  pefile section .text PointerToRawData.
- capstone and pefile are installed for python3.
- Prior rounds decoded all of .text with disasm_lite using 16-byte sliding windows and got
  1394161 instructions / 4063093 bytes (100.08 percent of section). Use that same method.
- LIBRARY PRELUDE already exists and you MUST use it, it defines COLS, VTS, CL, nm:
    import sys
    sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
    from m1_common import *
  VTS maps a column VA to a list of vtable VAs. COLS[c] has keys td (type descriptor VA) and
  mdisp (the object displacement this vtable is installed at). nm(td) returns the C++ class name.

## The question this round has to answer
A vtable virtual address can be written into memory in these forms:
  (1) inline store:   mov dword ptr [reg + D], <vftableVA>      (this IS visible at the site)
  (2) inline global:  mov dword ptr [imm32], <vftableVA>
  (3) vptr in a register passed to a shared constructor:
        mov edx, <vftableVA>   /  mov ecx, <vftableVA>
        call <ctor>
      and the ACTUAL store happens inside the callee, e.g. mov dword ptr [ecx + D], edx
      or mov dword ptr [ecx + D], <some vftableVA>.
  Form (3) is invisible to a scan that only looks at store instructions at the call site.
Two vtable positions were found to have NO store of form (1) or (2) anywhere in .text:
  0x7f7a1c  class name starts with V?$DynamicVectorClass@PAUWinsockBufferType@WinsockInterfaceClass
  0x7f7aec  class name starts with V?$DynamicVectorClass@PAE
Each has exactly one .text reference: 0x7b19c8 mov edx, 0x7f7a1c and 0x7b2dba mov edx, 0x7f7aec.

## Task (one pass, output ALL evidence in one command)
1. Confirm the two reference sites and print the surrounding 8 instructions before and 8 after
   each (disassemble from the enclosing function start; find the function start by scanning
   backwards at most 4096 bytes for a preceding int3 / ret padding or a call target that lands
   on the site).
2. For each site, identify the call instruction that consumes edx (the first call within the
   next 12 instructions) and report its target address.
3. Disassemble the callee from its target for at most 600 bytes and report every instruction
   that stores to memory, printing address, mnemonic, operands. State explicitly whether any
   store writes the vptr (the value in edx, or a literal vtable VA) and at which displacement.
4. Global census: over the whole .text, count the pattern  mov reg, <vtableVA>  immediately
   followed within 4 instructions by a direct  call rel32  (form 3). Report:
     - total occurrences
     - number of DISTINCT vtable VAs appearing in that pattern
     - number of those VAs that have NO form (1) or form (2) store anywhere (the truly
       store-invisible set)  <- this is the headline number
     - the top 10 most frequent call targets in that pattern, with call counts
5. Secondary: for these four classes the layout fitting produced a duplicate claim
   displacement, one position each is not covered at its claim displacement:
     VAircraftClass position 0x7e2288
     VInfantryClass position 0x7eb03c
     VTerrainClass  position 0x7f5200
     VUnitClass     position 0x7f5c54
   For each, list ALL vtable positions of that class together with their claim displacement,
   and say whether two positions share the same displacement (a tie that the fitting guessed).

## Controls you MUST include in the same output
- C1 positive: the value 0x7f7a1c must be found by a raw bytes.find of its 4-byte little-endian
  form in .text (report the count). A method that finds 0 hits is broken.
- C2 negative: pick 100 random 4-byte values that are NOT vtable VAs, run the same find, and
  assert the count of accidental collisions with valid decoded instructions is small; report it.
- C3 sanity: your census instruction count for the whole .text must be reported and must land
  within 1 percent of 1394161; if it does not, say so loudly.

## Hard constraints
- NEVER call md.disasm() with detail=True on a large buffer. Use disasm_lite with 16-byte
  sliding windows only, and only open detail on individual short windows if you truly need it.
- Every command must have a timeout.
- Write your numeric output as JSON to _r252_r17/e1/out.json and print the same numbers.
- No backticks in any file you write. No ledger edits. Read-only outside your e1 directory.
