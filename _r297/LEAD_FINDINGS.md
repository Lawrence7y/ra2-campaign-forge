# R297 lead-side static findings (pre-executor, independently recomputed)

## F1 callback slot 0xb782c8 write/read set
TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Single streaming scan finds exactly 4 references to 0xb782c8, all in one small region:

7d06ca 8b35c882b700 mov esi,[0xb782c8]   ; save old
7d06d2 a3c882b700   mov [0xb782c8],eax   ; write new from [esp+0xc]
7d06e2 a1c882b700   mov eax,[0xb782c8]   ; getter
7d06e8 a1c882b700   mov eax,[0xb782c8]   ; getter + invoke

Function at 0x7d06be is the setter: push esi; push 9; call 0x7cd9f5; mov eax,[esp+0xc]; save old slot in esi; write new slot from eax; call 0x7cda56; restore esi and return old value. No direct callers of 0x7d06be in TSV (indirect/table call likely). Function at 0x7d06e8 is the dispatcher: load slot, test eax,eax, if nonzero push [esp+4] and call eax, normalize return to 0/1.

## F2 dispatcher callers are exactly the three R296 compare functions
TSV scan for call 0x7d06e8 finds exactly 3 sites:
7c9461 call 0x7d06e8 (S1 function)
7d1063 call 0x7d06e8 (S2 function)
7d33df call 0x7d06e8 (S3 function)
This establishes that the ABI dependency recorded in R296 applies to all three compare sites, not S3 alone. The callback writes ebx or not is now the single decisive question for all three reaching-definitions results.

## F3 positive control for setter input
call 0x7cd9f5 occurs 55 times in TSV, including 7d06c1 (setter source), 7d0f82 (S2 loop) and 7d33a5 (S3 loop). Its return value at [esp+0xc] becomes the registered callback pointer. Static identity of that pointer requires caller-side runtime or allocation context; no guessed numbers.

## Scope
All figures above are lead-side recomputation only. Executor cards A/B will independently confirm or refute with PE anchors and bounded callee analysis. No gamemd.exe launched, no whole-text detail disassembly, no runtime inference.
