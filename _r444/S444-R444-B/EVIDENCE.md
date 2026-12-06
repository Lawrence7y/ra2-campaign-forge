# S444-R444-B 静态取证证据（自动生成，静态只读；结论见 SUMMARY_B.md）

## 0. 环境 / 输入校验 / PE 段表
python=3.13.5  capstone=5.0.1280
EXE=/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
EXE_SIZE=4825360  (0x49a110)
SHA256_ACTUAL=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256_EXPECT=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
SHA256_MATCH=True
ImageBase=0x400000  SectionCount=5
SECTION .text    VA=0x00401000 RVA=0x001000 RAW=0x001000 VSIZE=0x3df38d RAWSIZE=0x3e0000
SECTION .rdata   VA=0x007e1000 RVA=0x3e1000 RAW=0x3e1000 VSIZE=0x030074 RAWSIZE=0x031000
SECTION .data    VA=0x00812000 RVA=0x412000 RAW=0x412000 VSIZE=0x367be4 RAWSIZE=0x06c000
SECTION .rsrc    VA=0x00b7a000 RVA=0x77a000 RAW=0x47e000 VSIZE=0x018128 RAWSIZE=0x019000
SECTION .detour  VA=0x00b93000 RVA=0x793000 RAW=0x497000 VSIZE=0x002718 RAWSIZE=0x003000
TEXT VA=0x401000 RAW=0x1000 SIZE=0x3e0000  (VA-BASE)==RAW : True

### W1_FUNC_7D02BE  VA=0x007d02be  SIZE=0x110  INSN_COUNT=72
| VA | BYTES | MNEMONIC | OPERANDS |
|---|---|---|---|
| 0x007d02be | a1908bb700 | mov | eax, dword ptr [0xb78b90] |
| 0x007d02c3 | 85c0 | test | eax, eax |
| 0x007d02c5 | 0f84c3000000 | je | 0x7d038e |
| 0x007d02cb | 8b0d888bb700 | mov | ecx, dword ptr [0xb78b88] |
| 0x007d02d1 | 6800400000 | push | 0x4000 |
| 0x007d02d6 | c1e10f | shl | ecx, 0xf |
| 0x007d02d9 | 03480c | add | ecx, dword ptr [eax + 0xc] |
| 0x007d02dc | 6800800000 | push | 0x8000 |
| 0x007d02e1 | 51 | push | ecx |
| 0x007d02e2 | ff1590127e00 | call | dword ptr [0x7e1290] |
| 0x007d02e8 | 8b0d888bb700 | mov | ecx, dword ptr [0xb78b88] |
| 0x007d02ee | a1908bb700 | mov | eax, dword ptr [0xb78b90] |
| 0x007d02f3 | ba00000080 | mov | edx, 0x80000000 |
| 0x007d02f8 | d3ea | shr | edx, cl |
| 0x007d02fa | 095008 | or | dword ptr [eax + 8], edx |
| 0x007d02fd | a1908bb700 | mov | eax, dword ptr [0xb78b90] |
| 0x007d0302 | 8b0d888bb700 | mov | ecx, dword ptr [0xb78b88] |
| 0x007d0308 | 8b4010 | mov | eax, dword ptr [eax + 0x10] |
| 0x007d030b | 83a488c400000000 | and | dword ptr [eax + ecx*4 + 0xc4], 0 |
| 0x007d0313 | a1908bb700 | mov | eax, dword ptr [0xb78b90] |
| 0x007d0318 | 8b4010 | mov | eax, dword ptr [eax + 0x10] |
| 0x007d031b | fe4843 | dec | byte ptr [eax + 0x43] |
| 0x007d031e | a1908bb700 | mov | eax, dword ptr [0xb78b90] |
| 0x007d0323 | 8b4810 | mov | ecx, dword ptr [eax + 0x10] |
| 0x007d0326 | 80794300 | cmp | byte ptr [ecx + 0x43], 0 |
| 0x007d032a | 7509 | jne | 0x7d0335 |
| 0x007d032c | 836004fe | and | dword ptr [eax + 4], 0xfffffffe |
| 0x007d0330 | a1908bb700 | mov | eax, dword ptr [0xb78b90] |
| 0x007d0335 | 837808ff | cmp | dword ptr [eax + 8], -1 |
| 0x007d0339 | 754c | jne | 0x7d0387 |
| 0x007d033b | 833d948bb70001 | cmp | dword ptr [0xb78b94], 1 |
| 0x007d0342 | 7e43 | jle | 0x7d0387 |
| 0x007d0344 | ff7010 | push | dword ptr [eax + 0x10] |
| 0x007d0347 | 6a00 | push | 0 |
| 0x007d0349 | ff359c8bb700 | push | dword ptr [0xb78b9c] |
| 0x007d034f | ff157c127e00 | call | dword ptr [0x7e127c] |
| 0x007d0355 | a1948bb700 | mov | eax, dword ptr [0xb78b94] |
| 0x007d035a | 8b15988bb700 | mov | edx, dword ptr [0xb78b98] |
| 0x007d0360 | 8d0480 | lea | eax, [eax + eax*4] |
| 0x007d0363 | c1e002 | shl | eax, 2 |
| 0x007d0366 | 8bc8 | mov | ecx, eax |
| 0x007d0368 | a1908bb700 | mov | eax, dword ptr [0xb78b90] |
| 0x007d036d | 2bc8 | sub | ecx, eax |
| 0x007d036f | 8d4c11ec | lea | ecx, [ecx + edx - 0x14] |
| 0x007d0373 | 51 | push | ecx |
| 0x007d0374 | 8d4814 | lea | ecx, [eax + 0x14] |
| 0x007d0377 | 51 | push | ecx |
| 0x007d0378 | 50 | push | eax |
| 0x007d0379 | e8129dffff | call | 0x7ca090 |
| 0x007d037e | 83c40c | add | esp, 0xc |
| 0x007d0381 | ff0d948bb700 | dec | dword ptr [0xb78b94] |
| 0x007d0387 | 8325908bb70000 | and | dword ptr [0xb78b90], 0 |
| 0x007d038e | c3 | ret |  |
| 0x007d038f | 55 | push | ebp |
| 0x007d0390 | 8bec | mov | ebp, esp |
| 0x007d0392 | 81ec3c010000 | sub | esp, 0x13c |
| 0x007d0398 | a1948bb700 | mov | eax, dword ptr [0xb78b94] |
| 0x007d039d | 53 | push | ebx |
| 0x007d039e | 56 | push | esi |
| 0x007d039f | 57 | push | edi |
| 0x007d03a0 | 8d0480 | lea | eax, [eax + eax*4] |
| 0x007d03a3 | c1e002 | shl | eax, 2 |
| 0x007d03a6 | 50 | push | eax |
| 0x007d03a7 | ff35988bb700 | push | dword ptr [0xb78b98] |
| 0x007d03ad | ff159c127e00 | call | dword ptr [0x7e129c] |
| 0x007d03b3 | 85c0 | test | eax, eax |
| 0x007d03b5 | 7408 | je | 0x7d03bf |
| 0x007d03b7 | 83c8ff | or | eax, 0xffffffff |
| 0x007d03ba | e9bd020000 | jmp | 0x7d067c |
| 0x007d03bf | 8b1d988bb700 | mov | ebx, dword ptr [0xb78b98] |
| 0x007d03c5 | 33ff | xor | edi, edi |
| 0x007d03c7 | 393d948bb700 | cmp | dword ptr [0xb78b94], edi |
FIRST_RET[W1_FUNC_7D02BE] = #0x007d038e

### W2_7CF7A0  VA=0x007cf7a0  SIZE=0x80  INSN_COUNT=42
| VA | BYTES | MNEMONIC | OPERANDS |
|---|---|---|---|
| 0x007cf7a0 | b700 | mov | bh, 0 |
| 0x007cf7a2 | 008325948bb7 | add | byte ptr [ebx - 0x48746bdb], al |
| 0x007cf7a8 | 0000 | add | byte ptr [eax], al |
| 0x007cf7aa | 6a01 | push | 1 |
| 0x007cf7ac | a38c8bb700 | mov | dword ptr [0xb78b8c], eax |
| 0x007cf7b1 | c705848bb70010000000 | mov | dword ptr [0xb78b84], 0x10 |
| 0x007cf7bb | 58 | pop | eax |
| 0x007cf7bc | c3 | ret |  |
| 0x007cf7bd | a1948bb700 | mov | eax, dword ptr [0xb78b94] |
| 0x007cf7c2 | 8d0c80 | lea | ecx, [eax + eax*4] |
| 0x007cf7c5 | a1988bb700 | mov | eax, dword ptr [0xb78b98] |
| 0x007cf7ca | 8d0c88 | lea | ecx, [eax + ecx*4] |
| 0x007cf7cd | 3bc1 | cmp | eax, ecx |
| 0x007cf7cf | 7314 | jae | 0x7cf7e5 |
| 0x007cf7d1 | 8b542404 | mov | edx, dword ptr [esp + 4] |
| 0x007cf7d5 | 2b500c | sub | edx, dword ptr [eax + 0xc] |
| 0x007cf7d8 | 81fa00001000 | cmp | edx, 0x100000 |
| 0x007cf7de | 7207 | jb | 0x7cf7e7 |
| 0x007cf7e0 | 83c014 | add | eax, 0x14 |
| 0x007cf7e3 | ebe8 | jmp | 0x7cf7cd |
| 0x007cf7e5 | 33c0 | xor | eax, eax |
| 0x007cf7e7 | c3 | ret |  |
| 0x007cf7e8 | 55 | push | ebp |
| 0x007cf7e9 | 8bec | mov | ebp, esp |
| 0x007cf7eb | 83ec14 | sub | esp, 0x14 |
| 0x007cf7ee | 8b550c | mov | edx, dword ptr [ebp + 0xc] |
| 0x007cf7f1 | 8b4d08 | mov | ecx, dword ptr [ebp + 8] |
| 0x007cf7f4 | 53 | push | ebx |
| 0x007cf7f5 | 56 | push | esi |
| 0x007cf7f6 | 8b4110 | mov | eax, dword ptr [ecx + 0x10] |
| 0x007cf7f9 | 8bf2 | mov | esi, edx |
| 0x007cf7fb | 2b710c | sub | esi, dword ptr [ecx + 0xc] |
| 0x007cf7fe | 8b5afc | mov | ebx, dword ptr [edx - 4] |
| 0x007cf801 | 83c2fc | add | edx, -4 |
| 0x007cf804 | 57 | push | edi |
| 0x007cf805 | c1ee0f | shr | esi, 0xf |
| 0x007cf808 | 8bce | mov | ecx, esi |
| 0x007cf80a | 8b7afc | mov | edi, dword ptr [edx - 4] |
| 0x007cf80d | 69c904020000 | imul | ecx, ecx, 0x204 |
| 0x007cf813 | 4b | dec | ebx |
| 0x007cf814 | 897dfc | mov | dword ptr [ebp - 4], edi |
| 0x007cf817 | 8d8c0144010000 | lea | ecx, [ecx + eax + 0x144] |
FIRST_RET[W2_7CF7A0] = #0x007cf7bc

### W3_7CFAE0  VA=0x007cfae0  SIZE=0x80  INSN_COUNT=45
| VA | BYTES | MNEMONIC | OPERANDS |
|---|---|---|---|
| 0x007cfae0 | 0cff | or | al, 0xff |
| 0x007cfae2 | 0d948bb700 | or | eax, 0xb78b94 |
| 0x007cfae7 | 3b05908bb700 | cmp | eax, dword ptr [0xb78b90] |
| 0x007cfaed | 7603 | jbe | 0x7cfaf2 |
| 0x007cfaef | 83e814 | sub | eax, 0x14 |
| 0x007cfaf2 | 8b0d988bb700 | mov | ecx, dword ptr [0xb78b98] |
| 0x007cfaf8 | 890d8c8bb700 | mov | dword ptr [0xb78b8c], ecx |
| 0x007cfafe | eb03 | jmp | 0x7cfb03 |
| 0x007cfb00 | 8b4508 | mov | eax, dword ptr [ebp + 8] |
| 0x007cfb03 | a3908bb700 | mov | dword ptr [0xb78b90], eax |
| 0x007cfb08 | 8935888bb700 | mov | dword ptr [0xb78b88], esi |
| 0x007cfb0e | 5f | pop | edi |
| 0x007cfb0f | 5e | pop | esi |
| 0x007cfb10 | 5b | pop | ebx |
| 0x007cfb11 | c9 | leave |  |
| 0x007cfb12 | c3 | ret |  |
| 0x007cfb13 | 55 | push | ebp |
| 0x007cfb14 | 8bec | mov | ebp, esp |
| 0x007cfb16 | 83ec14 | sub | esp, 0x14 |
| 0x007cfb19 | a1948bb700 | mov | eax, dword ptr [0xb78b94] |
| 0x007cfb1e | 8b15988bb700 | mov | edx, dword ptr [0xb78b98] |
| 0x007cfb24 | 53 | push | ebx |
| 0x007cfb25 | 56 | push | esi |
| 0x007cfb26 | 8d0480 | lea | eax, [eax + eax*4] |
| 0x007cfb29 | 57 | push | edi |
| 0x007cfb2a | 8d3c82 | lea | edi, [edx + eax*4] |
| 0x007cfb2d | 8b4508 | mov | eax, dword ptr [ebp + 8] |
| 0x007cfb30 | 897dfc | mov | dword ptr [ebp - 4], edi |
| 0x007cfb33 | 8d4817 | lea | ecx, [eax + 0x17] |
| 0x007cfb36 | 83e1f0 | and | ecx, 0xfffffff0 |
| 0x007cfb39 | 894df0 | mov | dword ptr [ebp - 0x10], ecx |
| 0x007cfb3c | c1f904 | sar | ecx, 4 |
| 0x007cfb3f | 49 | dec | ecx |
| 0x007cfb40 | 83f920 | cmp | ecx, 0x20 |
| 0x007cfb43 | 7d0e | jge | 0x7cfb53 |
| 0x007cfb45 | 83ceff | or | esi, 0xffffffff |
| 0x007cfb48 | d3ee | shr | esi, cl |
| 0x007cfb4a | 834df8ff | or | dword ptr [ebp - 8], 0xffffffff |
| 0x007cfb4e | 8975f4 | mov | dword ptr [ebp - 0xc], esi |
| 0x007cfb51 | eb10 | jmp | 0x7cfb63 |
| 0x007cfb53 | 83c1e0 | add | ecx, -0x20 |
| 0x007cfb56 | 83c8ff | or | eax, 0xffffffff |
| 0x007cfb59 | 33f6 | xor | esi, esi |
| 0x007cfb5b | d3e8 | shr | eax, cl |
| 0x007cfb5d | 8975f4 | mov | dword ptr [ebp - 0xc], esi |
FIRST_RET[W3_7CFAE0] = #0x007cfb12

## 4. W1 寄存器数据流（eax/ecx/edx 标 ***）/ 绝对地址访存 / call-jmp
| VA | MNEM | DEST <= SYMBOLIC | B78B* 字面 |
|---|---|---|---|
| 0x007d02be | mov | ***eax <= mov(mem[disp=0xb78b90]) | 0xb78b90 |
| 0x007d02cb | mov | ***ecx <= mov(mem[disp=0xb78b88]) | 0xb78b88 |
| 0x007d02d6 | shl | ***ecx <= shl(mov(mem[disp=0xb78b88]),0xf) |  |
| 0x007d02d9 | add | ***ecx <= add(shl(mov(mem[disp=0xb78b88]),0xf),mem[{eax:=mov(mem[disp=0xb78b90])} disp=0xc]) |  |
| 0x007d02e8 | mov | ***ecx <= mov(mem[disp=0xb78b88]) | 0xb78b88 |
| 0x007d02ee | mov | ***eax <= mov(mem[disp=0xb78b90]) | 0xb78b90 |
| 0x007d02f3 | mov | ***edx <= mov(0x80000000) |  |
| 0x007d02f8 | shr | ***edx <= shr(mov(0x80000000),?cl) |  |
| 0x007d02fd | mov | ***eax <= mov(mem[disp=0xb78b90]) | 0xb78b90 |
| 0x007d0302 | mov | ***ecx <= mov(mem[disp=0xb78b88]) | 0xb78b88 |
| 0x007d0308 | mov | ***eax <= mov(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x10]) |  |
| 0x007d0313 | mov | ***eax <= mov(mem[disp=0xb78b90]) | 0xb78b90 |
| 0x007d0318 | mov | ***eax <= mov(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x10]) |  |
| 0x007d031e | mov | ***eax <= mov(mem[disp=0xb78b90]) | 0xb78b90 |
| 0x007d0323 | mov | ***ecx <= mov(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x10]) |  |
| 0x007d0330 | mov | ***eax <= mov(mem[disp=0xb78b90]) | 0xb78b90 |
| 0x007d0355 | mov | ***eax <= mov(mem[disp=0xb78b94]) |  |
| 0x007d035a | mov | ***edx <= mov(mem[disp=0xb78b98]) |  |
| 0x007d0360 | lea | ***eax <= lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]) |  |
| 0x007d0363 | shl | ***eax <= shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2) |  |
| 0x007d0366 | mov | ***ecx <= mov(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2)) |  |
| 0x007d0368 | mov | ***eax <= mov(mem[disp=0xb78b90]) | 0xb78b90 |
| 0x007d036d | sub | ***ecx <= sub(mov(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2)),mov(mem[disp=0xb78b90])) |  |
| 0x007d036f | lea | ***ecx <= lea(mem[{ecx:=sub(mov(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2)),mov(mem[disp=0xb78b90]))} {edx:=mov(mem[disp=0xb78b98])}*1 disp=-0x14]) |  |
| 0x007d0374 | lea | ***ecx <= lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) |  |
| 0x007d037e | add | esp <= add(?esp,0xc) |  |
| 0x007d0387 | and | (no GPR dest) | 0xb78b90 |
| 0x007d0390 | mov | ebp <= mov(add(?esp,0xc)) |  |
| 0x007d0392 | sub | esp <= sub(add(?esp,0xc),0x13c) |  |
| 0x007d0398 | mov | ***eax <= mov(mem[disp=0xb78b94]) |  |
| 0x007d03a0 | lea | ***eax <= lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]) |  |
| 0x007d03a3 | shl | ***eax <= shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2) |  |
| 0x007d03b7 | or | ***eax <= or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) |  |
| 0x007d03bf | mov | ebx <= mov(mem[disp=0xb78b98]) |  |
| 0x007d03c5 | xor | edi <= ZERO |  |

-- W1 首 ret 之前的 call/jmp --
  0x007d02e2 bytes=ff1590127e00 call dword ptr [0x7e1290]  before_first_ret=True
  0x007d034f bytes=ff157c127e00 call dword ptr [0x7e127c]  before_first_ret=True
  0x007d0379 bytes=e8129dffff call 0x7ca090  before_first_ret=True
  0x007d03ad bytes=ff159c127e00 call dword ptr [0x7e129c]  before_first_ret=False
  0x007d03ba bytes=e9bd020000 jmp 0x7d067c  before_first_ret=False

-- W1 所有绝对寻址 [imm32] 访存（含读，W=写）--
  ABS 0x007d02be bytes=a1908bb700 mov [0x00b78b90] RW=R
       TRACKED_SLOT 0x00b78b90; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d02cb bytes=8b0d888bb700 mov [0x00b78b88] RW=R
       TRACKED_SLOT 0x00b78b88; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d02e2 bytes=ff1590127e00 call [0x007e1290] RW=R
  ABS 0x007d02e8 bytes=8b0d888bb700 mov [0x00b78b88] RW=R
       TRACKED_SLOT 0x00b78b88; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d02ee bytes=a1908bb700 mov [0x00b78b90] RW=R
       TRACKED_SLOT 0x00b78b90; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d02fd bytes=a1908bb700 mov [0x00b78b90] RW=R
       TRACKED_SLOT 0x00b78b90; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d0302 bytes=8b0d888bb700 mov [0x00b78b88] RW=R
       TRACKED_SLOT 0x00b78b88; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d0313 bytes=a1908bb700 mov [0x00b78b90] RW=R
       TRACKED_SLOT 0x00b78b90; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d031e bytes=a1908bb700 mov [0x00b78b90] RW=R
       TRACKED_SLOT 0x00b78b90; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d0330 bytes=a1908bb700 mov [0x00b78b90] RW=R
       TRACKED_SLOT 0x00b78b90; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d033b bytes=833d948bb70001 cmp [0x00b78b94] RW=R
  ABS 0x007d0349 bytes=ff359c8bb700 push [0x00b78b9c] RW=R
  ABS 0x007d034f bytes=ff157c127e00 call [0x007e127c] RW=R
  ABS 0x007d0355 bytes=a1948bb700 mov [0x00b78b94] RW=R
  ABS 0x007d035a bytes=8b15988bb700 mov [0x00b78b98] RW=R
  ABS 0x007d0368 bytes=a1908bb700 mov [0x00b78b90] RW=R
       TRACKED_SLOT 0x00b78b90; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d0381 bytes=ff0d948bb700 dec [0x00b78b94] RW=W
  ABS 0x007d0387 bytes=8325908bb70000 and [0x00b78b90] RW=W
       TRACKED_SLOT 0x00b78b90; eax/ecx/edx state immediately before = eax=or(shl(lea(mem[{eax:=mov(mem[disp=0xb78b94])} {eax:=mov(mem[disp=0xb78b94])}*4 disp=0x0]),0x2),0xffffffff) | ecx=lea(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x14]) | edx=mov(mem[disp=0xb78b98])
  ABS 0x007d0398 bytes=a1948bb700 mov [0x00b78b94] RW=R
  ABS 0x007d03a7 bytes=ff35988bb700 push [0x00b78b98] RW=R
  ABS 0x007d03ad bytes=ff159c127e00 call [0x007e129c] RW=R
  ABS 0x007d03bf bytes=8b1d988bb700 mov [0x00b78b98] RW=R
  ABS 0x007d03c7 bytes=393d948bb700 cmp [0x00b78b94] RW=R

-- KEY 指令前后各 4 条（W1 内）--

KEY 0x007d02d9  KEY_A: add ecx,[eax+0xc]
  精确字节(8)=03480c6800800000   正控预期='83a488c400000000' -> False
     0x007d02c5 0f84c3000000         je      0x7d038e
     0x007d02cb 8b0d888bb700         mov     ecx, dword ptr [0xb78b88]
     0x007d02d1 6800400000           push    0x4000
     0x007d02d6 c1e10f               shl     ecx, 0xf
  >> 0x007d02d9 03480c               add     ecx, dword ptr [eax + 0xc] <== KEY
     0x007d02dc 6800800000           push    0x8000
     0x007d02e1 51                   push    ecx
     0x007d02e2 ff1590127e00         call    dword ptr [0x7e1290]
     0x007d02e8 8b0d888bb700         mov     ecx, dword ptr [0xb78b88]

KEY 0x007d0308  KEY_B: second-level deref of eax
  精确字节(8)=8b401083a488c400   正控预期='83a488c400000000' -> False
     0x007d02f8 d3ea                 shr     edx, cl
     0x007d02fa 095008               or      dword ptr [eax + 8], edx
     0x007d02fd a1908bb700           mov     eax, dword ptr [0xb78b90]
     0x007d0302 8b0d888bb700         mov     ecx, dword ptr [0xb78b88]
  >> 0x007d0308 8b4010               mov     eax, dword ptr [eax + 0x10] <== KEY
     0x007d030b 83a488c400000000     and     dword ptr [eax + ecx*4 + 0xc4], 0
     0x007d0313 a1908bb700           mov     eax, dword ptr [0xb78b90]
     0x007d0318 8b4010               mov     eax, dword ptr [eax + 0x10]
     0x007d031b fe4843               dec     byte ptr [eax + 0x43]

KEY 0x007d030b  KEY_C: and dword ptr [eax+ecx*4+0xc4],0
  精确字节(8)=83a488c400000000   正控预期='83a488c400000000' -> True
     0x007d02fa 095008               or      dword ptr [eax + 8], edx
     0x007d02fd a1908bb700           mov     eax, dword ptr [0xb78b90]
     0x007d0302 8b0d888bb700         mov     ecx, dword ptr [0xb78b88]
     0x007d0308 8b4010               mov     eax, dword ptr [eax + 0x10]
  >> 0x007d030b 83a488c400000000     and     dword ptr [eax + ecx*4 + 0xc4], 0 <== KEY
     0x007d0313 a1908bb700           mov     eax, dword ptr [0xb78b90]
     0x007d0318 8b4010               mov     eax, dword ptr [eax + 0x10]
     0x007d031b fe4843               dec     byte ptr [eax + 0x43]
     0x007d031e a1908bb700           mov     eax, dword ptr [0xb78b90]

-- W1 关键寄存器状态快照（在 KEY 点）--
  @0x007d02d9: eax=mov(mem[disp=0xb78b90]) [set@0x7d02be] | ecx=add(shl(mov(mem[disp=0xb78b88]),0xf),mem[{eax:=mov(mem[disp=0xb78b90])} disp=0xc]) [set@0x7d02d9] | edx=<unset> [set@<unset>]
  @0x007d0308: eax=mov(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x10]) [set@0x7d0308] | ecx=mov(mem[disp=0xb78b88]) [set@0x7d0302] | edx=shr(mov(0x80000000),?cl) [set@0x7d02f8]
  @0x007d030b: eax=mov(mem[{eax:=mov(mem[disp=0xb78b90])} disp=0x10]) [set@0x7d0308] | ecx=mov(mem[disp=0xb78b88]) [set@0x7d0302] | edx=shr(mov(0x80000000),?cl) [set@0x7d02f8]

## 5. W2/W3 内 B78B88/8C/90 引用点与 eax/ecx 状态

-- W2_7CF7A0 (first_ret=#0x007cf7bc) --
  HIT 0x007cf7ac a38c8bb700 mov dword ptr [0xb78b8c], eax literals=['0xb78b8c']
       eax=<unset>  ecx=<unset>  edx=<unset>

-- W3_7CFAE0 (first_ret=#0x007cfb12) --
  HIT 0x007cfae7 3b05908bb700 cmp eax, dword ptr [0xb78b90] literals=['0xb78b90']
       eax=or(?eax,0xb78b94)  ecx=<unset>  edx=<unset>
  HIT 0x007cfaf8 890d8c8bb700 mov dword ptr [0xb78b8c], ecx literals=['0xb78b8c']
       eax=sub(or(?eax,0xb78b94),0x14)  ecx=mov(mem[disp=0xb78b98])  edx=<unset>
  HIT 0x007cfb03 a3908bb700 mov dword ptr [0xb78b90], eax literals=['0xb78b90']
       eax=mov(mem[ebp disp=0x8])  ecx=mov(mem[disp=0xb78b98])  edx=<unset>
  HIT 0x007cfb08 8935888bb700 mov dword ptr [0xb78b88], esi literals=['0xb78b88']
       eax=mov(mem[ebp disp=0x8])  ecx=mov(mem[disp=0xb78b98])  edx=<unset>

## 6. 正控 / 反控（同一次运行）
POS1 0x7D030B bytes(8) = 83a488c400000000  expect 83a488c400000000  MATCH=True
POS2 0x7CFB03 bytes(5) = a3908bb700  expect a3908bb700(mov [0xB78B90],eax)  MATCH=True
POS2 decoded = 0x007cfb03 a3908bb700 mov dword ptr [0xb78b90], eax

## 7. 0xB78B8C 全 .text imm32 字面字节扫描（不做 detail 全段）
LITERAL 8C 8B B7 00 (0x00B78B8C) .text HITS=4
  VA list = ['0x7cf7ad', '0x7cfafa', '0x7cfb64', '0x7cfc0a']
NEGCTRL LITERAL 8E 8B B7 00 (0x00B78B8E, fictitious) .text HITS=0  EXPECT_ZERO=True
  VA list = []

## 9. 指定的 4 处 0xB78B8C 引用逐处复核（含指令起点寄存器快照）

REF SPECIFIED  VA=0x007cf7ad
  +/-6 raw bytes (0x7cf7a7..0x7cf7b2) = b700006a01a38c8bb700c705
  bytes@VA(8) = 8c8bb700c705848b
  DECODE: 0x007cf7ac a38c8bb700 mov dword ptr [0xb78b8c], eax
  ENCODING=MOFFS (A0/A1/A2/A3) absolute disp32, no ModRM   RW=W
  OWNER_WINDOW=W2_7CF7A0  FIRST_RET=0x007cf7bc
       REGTX@INSN eax=<unset> ecx=<unset> edx=<unset> esi=<unset>
       SAME_WINDOW_90_88_HITS=0

REF SPECIFIED  VA=0x007cfafa
  +/-6 raw bytes (0x7cfaf4..0x7cfaff) = 988bb700890d8c8bb700eb03
  bytes@VA(8) = 8c8bb700eb038b45
  DECODE: 0x007cfaf9 0d8c8bb700 or eax, 0xb78b8c
  ENCODING=imm32 literal (address used as data, NOT a memory deref)   RW=IMM-DATA
  OWNER_WINDOW=W3_7CFAE0  FIRST_RET=0x007cfb12
       REGTX@INSN eax=sub(or(?eax,0xb78b94),0x14) ecx=mov(mem[disp=0xb78b98]) edx=<unset> esi=<unset>
       SAME_WINDOW_90_88_HITS=3
         SAMEWIN 0x007cfae7 cmp eax, dword ptr [0xb78b90] bytes=3b05908bb700 slot=0xb78b90
         SAMEWIN 0x007cfb03 mov dword ptr [0xb78b90], eax bytes=a3908bb700 slot=0xb78b90
         SAMEWIN 0x007cfb08 mov dword ptr [0xb78b88], esi bytes=8935888bb700 slot=0xb78b88

REF SPECIFIED  VA=0x007cfb64
  +/-6 raw bytes (0x7cfb5e..0x7cfb69) = 75f48945f8a18c8bb7008bd8
  bytes@VA(8) = 8c8bb7008bd83bdf
  DECODE: 0x007cfb63 a18c8bb700 mov eax, dword ptr [0xb78b8c]
  ENCODING=MOFFS (A0/A1/A2/A3) absolute disp32, no ModRM   RW=R
  OWNER_WINDOW=OUTSIDE_ALL_THREE_WINDOWS  FIRST_RET=NONE_WITHIN_WINDOW
       REGTX@INSN eax=mov(mem[disp=0xb78b8c]) ecx=add(dec(sar(and(lea(mem[{eax:=mov(mem[ebp disp=0x8])} disp=0x17]),0xfffffff0),0x4)),-0x20) edx=<unset> esi=ZERO
       SAME_WINDOW_90_88_HITS=0

REF SPECIFIED  VA=0x007cfc0a
  +/-6 raw bytes (0x7cfc04..0x7cfc0f) = 0f020000891d8c8bb7008b43
  bytes@VA(8) = 8c8bb7008b43108b
  DECODE: 0x007cfc09 1d8c8bb700 sbb eax, 0xb78b8c
  ENCODING=imm32 literal (address used as data, NOT a memory deref)   RW=IMM-DATA
  OWNER_WINDOW=OUTSIDE_ALL_THREE_WINDOWS  FIRST_RET=NONE_WITHIN_WINDOW
       REGTX@INSN eax=ZERO ecx=mov(mem[{ebx:=mov(?eax)} disp=0x10]) edx=<unset> esi=<unset>
       SAME_WINDOW_90_88_HITS=0

## 9b. 全扫描命中的全部 0xB78B8C 字面（逐处）

REF SCAN  VA=0x007cf7ad
  +/-6 raw bytes (0x7cf7a7..0x7cf7b2) = b700006a01a38c8bb700c705
  bytes@VA(8) = 8c8bb700c705848b
  DECODE: 0x007cf7ac a38c8bb700 mov dword ptr [0xb78b8c], eax
  ENCODING=MOFFS (A0/A1/A2/A3) absolute disp32, no ModRM   RW=W
  OWNER_WINDOW=W2_7CF7A0  FIRST_RET=0x007cf7bc

REF SCAN  VA=0x007cfafa
  +/-6 raw bytes (0x7cfaf4..0x7cfaff) = 988bb700890d8c8bb700eb03
  bytes@VA(8) = 8c8bb700eb038b45
  DECODE: 0x007cfaf9 0d8c8bb700 or eax, 0xb78b8c
  ENCODING=imm32 literal (address used as data, NOT a memory deref)   RW=IMM-DATA
  OWNER_WINDOW=W3_7CFAE0  FIRST_RET=0x007cfb12

REF SCAN  VA=0x007cfb64
  +/-6 raw bytes (0x7cfb5e..0x7cfb69) = 75f48945f8a18c8bb7008bd8
  bytes@VA(8) = 8c8bb7008bd83bdf
  DECODE: 0x007cfb63 a18c8bb700 mov eax, dword ptr [0xb78b8c]
  ENCODING=MOFFS (A0/A1/A2/A3) absolute disp32, no ModRM   RW=R
  OWNER_WINDOW=OUTSIDE_ALL_THREE_WINDOWS  FIRST_RET=NONE_WITHIN_WINDOW

REF SCAN  VA=0x007cfc0a
  +/-6 raw bytes (0x7cfc04..0x7cfc0f) = 0f020000891d8c8bb7008b43
  bytes@VA(8) = 8c8bb7008b43108b
  DECODE: 0x007cfc09 1d8c8bb700 sbb eax, 0xb78b8c
  ENCODING=imm32 literal (address used as data, NOT a memory deref)   RW=IMM-DATA
  OWNER_WINDOW=OUTSIDE_ALL_THREE_WINDOWS  FIRST_RET=NONE_WITHIN_WINDOW

## 10. 机器可判据汇总
KEY_B second-level deref bytes = 8b401083a488c400
KEY_A bytes = 03480c6800800000
KEY_C bytes = 83a488c400000000
POS1_MATCH=True POS2_MATCH=True NEG_ZERO=True
SHA256_MATCH=True

ACTUAL_ROUNDS: <PENDING_MAIN_SESSION_FILL>
OVERTIME: <PENDING_MAIN_SESSION_FILL>
METHOD: static-only; bounded detail windows; full-.text scan is raw-byte imm32 literal only.
CAVEAT: no data-equivalence promoted to function-pointer semantics or runtime object identity.
