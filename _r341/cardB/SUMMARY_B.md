R341 CARD B SUMMARY - 0x7cf77f..0x7cf79b UPSTREAM REACHABILITY

== 1 corpus and PE basics ==
sha256 insn.tsv = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
sha256 gamemd.exe = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
insn.tsv physical lines = 1392706
insn.tsv parse failures = 0
insn.tsv parsed instructions = 1392706
ImageBase = 0x400000
.text VA = 0x1000  raw = 0x1000  SizeOfRawData = 0x3e0000  VirtualSize = 0x3df38d
section count = 5
0x7cf77f is instruction boundary = True ; 0x7cf79c is instruction boundary = True

== 2 raw bytes and capstone disasm 0x7cf700..0x7cf7c0 (16-byte rows) ==
007cf700  98 8b b7 00 56 57 8b 3d 90 12 7e 00 8d 70 0c 68
007cf710  00 40 00 00 68 00 00 10 00 ff 36 ff d7 68 00 80
007cf720  00 00 6a 00 ff 36 ff d7 ff 76 04 6a 00 ff 35 9c
007cf730  8b b7 00 ff d5 83 c6 14 43 3b 1d 94 8b b7 00 7c
007cf740  ce 5f 5e ff 35 98 8b b7 00 6a 00 ff 35 9c 8b b7
007cf750  00 ff d5 ff 35 9c 8b b7 00 ff 15 90 11 7e 00 5d
007cf760  5b c3 a1 84 c5 87 00 c3 8b 44 24 04 3d f8 03 00
007cf770  00 76 03 33 c0 c3 6a 01 a3 84 c5 87 00 58 c3 68
007cf780  40 01 00 00 6a 00 ff 35 9c 8b b7 00 ff 15 78 12
007cf790  7e 00 85 c0 a3 98 8b b7 00 75 01 c3 83 25 90 8b
007cf7a0  b7 00 00 83 25 94 8b b7 00 00 6a 01 a3 8c 8b b7
007cf7b0  00 c7 05 84 8b b7 00 10 00 00 00 58 c3 a1 94 8b
-- linear decode with markers --
  007cf700  98           cwde                                  [-]
  007cf701  8bb70056578b mov      esi, dword ptr [edi - 0x74a8aa00] [-]
  007cf707  3d90127e00   cmp      eax, 0x7e1290                [-]
  007cf70c  8d700c       lea      esi, [eax + 0xc]             [-]
  007cf70f  6800400000   push     0x4000                       [-]
  007cf714  6800001000   push     0x100000                     [-]
  007cf719  ff36         push     dword ptr [esi]              [-]
  007cf71b  ffd7         call     edi                          [CALL]
  007cf71d  6800800000   push     0x8000                       [-]
  007cf722  6a00         push     0                            [-]
  007cf724  ff36         push     dword ptr [esi]              [-]
  007cf726  ffd7         call     edi                          [CALL]
  007cf728  ff7604       push     dword ptr [esi + 4]          [-]
  007cf72b  6a00         push     0                            [-]
  007cf72d  ff359c8bb700 push     dword ptr [0xb78b9c]         [-]
  007cf733  ffd5         call     ebp                          [CALL]
  007cf735  83c614       add      esi, 0x14                    [-]
  007cf738  43           inc      ebx                          [-]
  007cf739  3b1d948bb700 cmp      ebx, dword ptr [0xb78b94]    [GLOBAL]
  007cf73f  7cce         jl       0x7cf70f                     [JCC]
  007cf741  5f           pop      edi                          [-]
  007cf742  5e           pop      esi                          [-]
  007cf743  ff35988bb700 push     dword ptr [0xb78b98]         [-]
  007cf749  6a00         push     0                            [-]
  007cf74b  ff359c8bb700 push     dword ptr [0xb78b9c]         [-]
  007cf751  ffd5         call     ebp                          [CALL]
  007cf753  ff359c8bb700 push     dword ptr [0xb78b9c]         [-]
  007cf759  ff1590117e00 call     dword ptr [0x7e1190]         [CALL]
  007cf75f  5d           pop      ebp                          [-]
  007cf760  5b           pop      ebx                          [-]
  007cf761  c3           ret                                   [RET]
  007cf762  a184c58700   mov      eax, dword ptr [0x87c584]    [-]
  007cf767  c3           ret                                   [RET]
  007cf768  8b442404     mov      eax, dword ptr [esp + 4]     [-]
  007cf76c  3df8030000   cmp      eax, 0x3f8                   [-]
  007cf771  7603         jbe      0x7cf776                     [JCC]
  007cf773  33c0         xor      eax, eax                     [-]
  007cf775  c3           ret                                   [RET]
  007cf776  6a01         push     1                            [-]
  007cf778  a384c58700   mov      dword ptr [0x87c584], eax    [-]
  007cf77d  58           pop      eax                          [-]
  007cf77e  c3           ret                                   [RET]
  007cf77f  6840010000   push     0x140                        [-]
  007cf784  6a00         push     0                            [-]
  007cf786  ff359c8bb700 push     dword ptr [0xb78b9c]         [-]
  007cf78c  ff1578127e00 call     dword ptr [0x7e1278]         [CALL]
  007cf792  85c0         test     eax, eax                     [-]
  007cf794  a3988bb700   mov      dword ptr [0xb78b98], eax    [-]
  007cf799  7501         jne      0x7cf79c                     [JCC]
  007cf79b  c3           ret                                   [RET]
  007cf79c  8325908bb70000 and      dword ptr [0xb78b90], 0      [GLOBAL]
  007cf7a3  8325948bb70000 and      dword ptr [0xb78b94], 0      [GLOBAL]
  007cf7aa  6a01         push     1                            [-]
  007cf7ac  a38c8bb700   mov      dword ptr [0xb78b8c], eax    [GLOBAL]
  007cf7b1  c705848bb70010000000 mov      dword ptr [0xb78b84], 0x10   [GLOBAL]
  007cf7bb  58           pop      eax                          [-]
  007cf7bc  c3           ret                                   [RET]
-- minimal ret-bounded function interval containing 0x7cf77f..0x7cf79b --
nearest ret before 0x7cf77f = 0x7cf77e
function entry = 0x7cf77f ; ret end = 0x7cf79b

-- writers of globals 0xb78b90/94/84/8c within [entry,HI] --
global writer count = 0

== 3 e8 rel32 direct calls targeting function entry ==
target entry = 0x7cf77f
callsite 0x7cf6d1 bytes e8a9000000 caller ret-bounded [0x7cf6b1,0x7cf6e8]
   007cf6af c9           leave    
   007cf6b0 c3           ret      
   007cf6b1 33c0         xor      eax, eax
   007cf6b3 6a00         push     0
   007cf6b5 39442408     cmp      dword ptr [esp + 8], eax
   007cf6b9 6800100000   push     0x1000
   007cf6be 0f94c0       sete     al
   007cf6c1 50           push     eax
   007cf6c2 ff1598127e00 call     dword ptr [0x7e1298]
   007cf6c8 85c0         test     eax, eax
   007cf6ca a39c8bb700   mov      dword ptr [0xb78b9c], eax
   007cf6cf 7415         je       0x7cf6e6
   007cf6d1 e8a9000000   call     0x7cf77f
   007cf6d6 85c0         test     eax, eax
   007cf6d8 750f         jne      0x7cf6e9
   007cf6da ff359c8bb700 push     dword ptr [0xb78b9c]
   007cf6e0 ff1590117e00 call     dword ptr [0x7e1190]
   007cf6e6 33c0         xor      eax, eax
   007cf6e8 c3           ret      
   007cf6e9 6a01         push     1
   007cf6eb 58           pop      eax
   007cf6ec c3           ret      
   007cf6ed 53           push     ebx
   007cf6ee 33db         xor      ebx, ebx
   007cf6f0 391d948bb700 cmp      dword ptr [0xb78b94], ebx
call hit count = 1

== 4 control-flow edges targeting any address in 0x7cf77f..0x7cf79b ==
0 hits
control-flow edge hit count = 0
-- sequential fall-through boundary into 0x7cf77f --
prev insn addr=0x7cf77e bytes=c3 decode=ret  next=0x7cf77f
address adjacency into 0x7cf77f = YES
prev is ret = True ; prev is jmp = False
true sequential fallthrough into 0x7cf77f = NO (ret/jmp blocks fallthrough)
-- raw bytes 0x7cf770..0x7cf780 --
  00 76 03 33 c0 c3 6a 01 a3 84 c5 87 00 58 c3 68

== 5 ZF provenance for jne at 0x7cf799 ==
-- decode from function entry to 0x7cf799 --
  007cf77f 6840010000   push     0x140
  007cf784 6a00         push     0
  007cf786 ff359c8bb700 push     dword ptr [0xb78b9c]
  007cf78c ff1578127e00 call     dword ptr [0x7e1278]
  007cf792 85c0         test     eax, eax
  007cf794 a3988bb700   mov      dword ptr [0xb78b98], eax
  007cf799 7501         jne      0x7cf79c
nearest ZF-affecting insn: addr=0x7cf792 bytes=85c0 decode=test eax, eax
source value class = REGISTER/IMM
calls between entry and ZF-insn = 1
   call at 0x7cf78c ff1578127e00 dword ptr [0x7e1278]
call-return(eax) feeding ZF-insn plausible = POSSIBLE
static constant ZF = UNDETERMINABLE without dynamic register/memory value

== 6 PE whole-file little-endian 32-bit address scan ==
0x7cf77f : 0 hits
0x7cf77f hit count = 0
0x7cf780 : 0 hits
0x7cf780 hit count = 0
0x7cf799 : 0 hits
0x7cf799 hit count = 0
0x7cf79c : 0 hits
0x7cf79c hit count = 0

== 7 positive and negative controls ==
-- positive: precise decode of 0x7cf799 and 0x7cf79b --
pos 0x7cf799 bytes 7501 decode jne 0x7cf79c
pos 0x7cf79b bytes c3 decode ret 
-- negative: 0x401000 first 16 bytes --
neg 0x401000[0:16] = 53 56 57 8b f1 ba 00 40 00 00 e8 f1 60 00 00 8d
neg 0x401000 contains any target = NO
-- count control: known e8 direct call sites near 0x7cd868 --
e8 calls whose TARGET is 0x7cd868 = 0 (card premise not borne out by corpus)
positive count control target = 0x7cf6b1 (callee of the e8 at 0x7cd868)
positive count control e8 caller count = 1
positive count control caller sites = 0x7cd868
interpretation: e8 scanning logic is sound; zero hits for 0x7cf77f is meaningful

== 8 conclusion ==
direct call to entry count = 1
pointer hits count = 0
control-flow edge hits into interval = 0
ZF statically constant = NO
conclusion = H1
H1 = direct call or address pointer to interval entry found -> supports independent function
H2 = ZF statically constant -> jne direction decidable
H3 = both missing -> statically undeterminable; dynamic evidence required

still not excluded explanations:
- function entry derived from nearest preceding ret; an earlier non-ret boundary may exist
- jne 0x7cf799 (75 01) jumps to 0x7cf79c when ZF=0, falls through to ret 0x7cf79b when ZF=1
- ZF source memory/register value can only be fixed by dynamic sampling
- pointer-shaped dwords may be incidental byte patterns; need relocation/table context to confirm

== recomputable command summary ==
single python3 script: parse _r281_lead/insn.tsv (tab: addr/bytes/mnem/ops); open PE;
sha256 both; .text VA/raw/size from pefile; capstone CS_MODE_32 single-point decode;
scan e8 rel32 targets, e9/eb/7x/0f8x edges, little-endian dword hits, controls.
corpus sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
