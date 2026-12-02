# R293-A 报告：0x67e440 LOADING GAME 路径上 0xa8b238 的写入来源

取证语料：insn.tsv sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
二进制：gamemd.exe sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
本报告与表格不含反引号。所有地址均为 VA。

## 结论

结论 L2：0x67e4e8 写入 0xa8b238 的值来自构造函数 0x680ff0 对 +0x3f0 的零填，
在该 LOADING GAME 路径上不存在把存储读入的非零值写入 +0x3f0 的证据。
因此 0x67e4e8 是清零，而不是恢复；mode 的初值来源仍在别处。

支持链：

1. 0x67e461 调用 0x680ff0；0x680ff9 之后的 objdump 真语义在 0x681009 以
   mov [eax+0x3f0],ecx 把 ecx=0 写进 +0x3f0（见第 4 节）。
2. 0x67e4ca 调用 0x681840 读入存储；0x681840 在 0x68189a 调用 0x6823d0，id=2 的输出
   指向 0x681840 栈上 0x11c 缓冲区，并非对象 +0x3f0；0x6823d0..0x6829a0 内
   无任何 0x3f0 引用，也无 reg+reg 或 reg+reg*4+disp 形式的 +0x3f0 写入（见第 3、5 节）。
3. 0x67e4e3 调用 0x6812d0，0x6812d0 仅 mov eax,[ecx+0x3f0] 并返回；
   0x67e4e8 立即 mov [0xa8b238],eax。
4. 全语料对 +0x3f0 的唯一同类写是 0x6812c4（setter 0x6812c0），其唯一调用点
   0x67d006 位于 SAVE 路径，前置 0x67cff8 mov edx,[0xa8b238]；LOADING GAME 路径
   不调用该 setter。

## 1. 严格函数边界

函数入口 0x67e440；前一条 0x67e43a 是 ret，0x67e43b..0x67e43f 是 5 条 nop。
末尾最后一条 ret 为 0x67e72c，字节 c3；其后 0x67e72d..0x67e72f 为 nop，
0x67e730 是下一条 sub esp,0x4c，即下一函数入口。

函数内 ret 全表：

  0067e4bd  c3            ret    
  0067e546  c3            ret    
  0067e5a1  c3            ret    
  0067e72c  c3            ret    

其中 0x67e4bd 是 StgOpenStorage 失败分支退出，0x67e4be 是其 jge 目标，
同属本函数；朴素遇 ret 即断会误拆。

函数内 jcc 且目标也落在本函数内的全表（共 18 条）：

  0067e4a6  7d16          jge    0x67e4be   target=0067e4be
  0067e4d5  7c5e          jl     0x67e535   target=0067e535
  0067e52f  7d16          jge    0x67e547   target=0067e547
  0067e551  750e          jne    0x67e561   target=0067e561
  0067e577  7d29          jge    0x67e5a2   target=0067e5a2
  0067e57f  7406          je     0x67e587   target=0067e587
  0067e58d  7406          je     0x67e595   target=0067e595
  0067e5c9  7c2c          jl     0x67e5f7   target=0067e5f7
  0067e5d8  7c13          jl     0x67e5ed   target=0067e5ed
  0067e5fd  750e          jne    0x67e60d   target=0067e60d
  0067e620  741f          je     0x67e641   target=0067e641
  0067e632  7d0d          jge    0x67e641   target=0067e641
  0067e639  7406          je     0x67e641   target=0067e641
  0067e664  750e          jne    0x67e674   target=0067e674
  0067e6ee  7406          je     0x67e6f6   target=0067e6f6
  0067e6fc  7406          je     0x67e704   target=0067e704
  0067e70a  7406          je     0x67e712   target=0067e712
  0067e718  7406          je     0x67e720   target=0067e720

指令条数（0x67e440..0x67e72c 闭区间）：255

终点之后：

  0067e72d  90            nop    
  0067e72e  90            nop    
  0067e72f  90            nop    
  0067e730  83ec4c        sub    esp, 0x4c

## 2. 全函数指令清单（地址 + 原始字节 + 反汇编）

  0067e440  81ec08050000  sub    esp, 0x508
  0067e446  53            push   ebx
  0067e447  55            push   ebp
  0067e448  56            push   esi
  0067e449  8bf1          mov    esi, ecx
  0067e44b  57            push   edi
  0067e44c  56            push   esi
  0067e44d  6820d68300    push   0x83d620  ; IMM 0x83d620  LITERAL: escaped bytes: \nLOADING GAME [%s]\n\x00Read  (newline-prefixed LOADING GAME [%s] string)
  0067e452  e88984d8ff    call   0x4068e0
  0067e457  83c408        add    esp, 8
  0067e45a  8d8c2424010000  lea    ecx, [esp + 0x124]
  0067e461  e88a2b0000    call   0x680ff0
  0067e466  8b3dc4117e00  mov    edi, dword ptr [0x7e11c4]
  0067e46c  8d442424      lea    eax, [esp + 0x24]
  0067e470  6a40          push   0x40  ; IMM 0x40
  0067e472  50            push   eax
  0067e473  33ed          xor    ebp, ebp
  0067e475  6aff          push   -1  ; IMM 0xffffffff
  0067e477  56            push   esi
  0067e478  55            push   ebp
  0067e479  55            push   ebp
  0067e47a  896c2428      mov    dword ptr [esp + 0x28], ebp
  0067e47e  ffd7          call   edi
  0067e480  8d4c2410      lea    ecx, [esp + 0x10]
  0067e484  e847190000    call   0x67fdd0
  0067e489  8b1de4157e00  mov    ebx, dword ptr [0x7e15e4]
  0067e48f  8d4c2410      lea    ecx, [esp + 0x10]
  0067e493  51            push   ecx
  0067e494  55            push   ebp
  0067e495  55            push   ebp
  0067e496  6a12          push   0x12  ; IMM 0x12
  0067e498  8d542434      lea    edx, [esp + 0x34]
  0067e49c  55            push   ebp
  0067e49d  52            push   edx
  0067e49e  896c2428      mov    dword ptr [esp + 0x28], ebp
  0067e4a2  ffd3          call   ebx
  0067e4a4  85c0          test   eax, eax
  0067e4a6  7d16          jge    0x67e4be
  0067e4a8  8d4c2410      lea    ecx, [esp + 0x10]
  0067e4ac  e81f190000    call   0x67fdd0
  0067e4b1  32c0          xor    al, al
  0067e4b3  5f            pop    edi
  0067e4b4  5e            pop    esi
  0067e4b5  5d            pop    ebp
  0067e4b6  5b            pop    ebx
  0067e4b7  81c408050000  add    esp, 0x508
  0067e4bd  c3            ret    
  0067e4be  8b442410      mov    eax, dword ptr [esp + 0x10]
  0067e4c2  8d8c2424010000  lea    ecx, [esp + 0x124]
  0067e4c9  50            push   eax
  0067e4ca  e871330000    call   0x681840
  0067e4cf  85c0          test   eax, eax
  0067e4d1  8d4c2410      lea    ecx, [esp + 0x10]
  0067e4d5  7c5e          jl     0x67e535
  0067e4d7  e8f4180000    call   0x67fdd0
  0067e4dc  8d8c2424010000  lea    ecx, [esp + 0x124]
  0067e4e3  e8e82d0000    call   0x6812d0
  0067e4e8  a338b2a800    mov    dword ptr [0xa8b238], eax
  0067e4ed  6810c1b000    push   0xb0c110  ; IMM 0xb0c110  LITERAL: NO_FILE_BYTES (VA in zero-fill / uninitialized data)
  0067e4f2  e8390d0500    call   0x6cf230
  0067e4f7  8d8c24a4000000  lea    ecx, [esp + 0xa4]
  0067e4fe  896c2418      mov    dword ptr [esp + 0x18], ebp
  0067e502  6a40          push   0x40  ; IMM 0x40
  0067e504  51            push   ecx
  0067e505  6aff          push   -1  ; IMM 0xffffffff
  0067e507  56            push   esi
  0067e508  55            push   ebp
  0067e509  55            push   ebp
  0067e50a  ffd7          call   edi
  0067e50c  8d4c2418      lea    ecx, [esp + 0x18]
  0067e510  e8bb180000    call   0x67fdd0
  0067e515  8d542418      lea    edx, [esp + 0x18]
  0067e519  8d8424a4000000  lea    eax, [esp + 0xa4]
  0067e520  52            push   edx
  0067e521  55            push   ebp
  0067e522  55            push   ebp
  0067e523  6a20          push   0x20  ; IMM 0x20
  0067e525  55            push   ebp
  0067e526  50            push   eax
  0067e527  896c2430      mov    dword ptr [esp + 0x30], ebp
  0067e52b  ffd3          call   ebx
  0067e52d  85c0          test   eax, eax
  0067e52f  7d16          jge    0x67e547
  0067e531  8d4c2418      lea    ecx, [esp + 0x18]
  0067e535  e896180000    call   0x67fdd0
  0067e53a  32c0          xor    al, al
  0067e53c  5f            pop    edi
  0067e53d  5e            pop    esi
  0067e53e  5d            pop    ebp
  0067e53f  5b            pop    ebx
  0067e540  81c408050000  add    esp, 0x508
  0067e546  c3            ret    
  0067e547  8b442418      mov    eax, dword ptr [esp + 0x18]
  0067e54b  896c241c      mov    dword ptr [esp + 0x1c], ebp
  0067e54f  3bc5          cmp    eax, ebp
  0067e551  750e          jne    0x67e561
  0067e553  6803400080    push   0x80004003  ; IMM 0x80004003  LITERAL: HRESULT E_POINTER
  0067e558  e8c3e11500    call   0x7dc720
  0067e55d  8b442418      mov    eax, dword ptr [esp + 0x18]
  0067e561  8b08          mov    ecx, dword ptr [eax]
  0067e563  8d54241c      lea    edx, [esp + 0x1c]
  0067e567  52            push   edx
  0067e568  55            push   ebp
  0067e569  6a10          push   0x10  ; IMM 0x10
  0067e56b  55            push   ebp
  0067e56c  68a8d58300    push   0x83d5a8  ; IMM 0x83d5a8  LITERAL: UTF-16LE string: CONTENTS
  0067e571  50            push   eax
  0067e572  ff5110        call   dword ptr [ecx + 0x10]
  0067e575  85c0          test   eax, eax
  0067e577  7d29          jge    0x67e5a2
  0067e579  8b44241c      mov    eax, dword ptr [esp + 0x1c]
  0067e57d  3bc5          cmp    eax, ebp
  0067e57f  7406          je     0x67e587
  0067e581  8b08          mov    ecx, dword ptr [eax]
  0067e583  50            push   eax
  0067e584  ff5108        call   dword ptr [ecx + 8]
  0067e587  8b442418      mov    eax, dword ptr [esp + 0x18]
  0067e58b  3bc5          cmp    eax, ebp
  0067e58d  7406          je     0x67e595
  0067e58f  8b10          mov    edx, dword ptr [eax]
  0067e591  50            push   eax
  0067e592  ff5208        call   dword ptr [edx + 8]
  0067e595  5f            pop    edi
  0067e596  5e            pop    esi
  0067e597  5d            pop    ebp
  0067e598  32c0          xor    al, al
  0067e59a  5b            pop    ebx
  0067e59b  81c408050000  add    esp, 0x508
  0067e5a1  c3            ret    
  0067e5a2  8d4c2414      lea    ecx, [esp + 0x14]
  0067e5a6  896c2414      mov    dword ptr [esp + 0x14], ebp
  0067e5aa  e831180000    call   0x67fde0
  0067e5af  8d442410      lea    eax, [esp + 0x10]
  0067e5b3  50            push   eax
  0067e5b4  68c07b8100    push   0x817bc0  ; IMM 0x817bc0  LITERAL: string:         À 
  0067e5b9  6a07          push   7  ; IMM 0x7
  0067e5bb  55            push   ebp
  0067e5bc  6840957e00    push   0x7e9540  ; IMM 0x7e9540
  0067e5c1  ff15fc157e00  call   dword ptr [0x7e15fc]
  0067e5c7  85c0          test   eax, eax
  0067e5c9  7c2c          jl     0x67e5f7
  0067e5cb  8b4c2410      mov    ecx, dword ptr [esp + 0x10]
  0067e5cf  51            push   ecx
  0067e5d0  ff1500167e00  call   dword ptr [0x7e1600]
  0067e5d6  85c0          test   eax, eax
  0067e5d8  7c13          jl     0x67e5ed
  0067e5da  8b442410      mov    eax, dword ptr [esp + 0x10]
  0067e5de  8d4c2414      lea    ecx, [esp + 0x14]
  0067e5e2  51            push   ecx
  0067e5e3  6898d58300    push   0x83d598  ; IMM 0x83d598  LITERAL: binary GUID: 8ed75c0d7064d2119b7400104b972fe8
  0067e5e8  8b10          mov    edx, dword ptr [eax]
  0067e5ea  50            push   eax
  0067e5eb  ff12          call   dword ptr [edx]
  0067e5ed  8b442410      mov    eax, dword ptr [esp + 0x10]
  0067e5f1  50            push   eax
  0067e5f2  8b10          mov    edx, dword ptr [eax]
  0067e5f4  ff5208        call   dword ptr [edx + 8]
  0067e5f7  8b442414      mov    eax, dword ptr [esp + 0x14]
  0067e5fb  3bc5          cmp    eax, ebp
  0067e5fd  750e          jne    0x67e60d
  0067e5ff  6803400080    push   0x80004003  ; IMM 0x80004003  LITERAL: HRESULT E_POINTER
  0067e604  e817e11500    call   0x7dc720
  0067e609  8b442414      mov    eax, dword ptr [esp + 0x14]
  0067e60d  8b54241c      mov    edx, dword ptr [esp + 0x1c]
  0067e611  8b08          mov    ecx, dword ptr [eax]
  0067e613  52            push   edx
  0067e614  50            push   eax
  0067e615  ff510c        call   dword ptr [ecx + 0xc]
  0067e618  896c2420      mov    dword ptr [esp + 0x20], ebp
  0067e61c  396c2414      cmp    dword ptr [esp + 0x14], ebp
  0067e620  741f          je     0x67e641
  0067e622  8d442414      lea    eax, [esp + 0x14]
  0067e626  8d4c2420      lea    ecx, [esp + 0x20]
  0067e62a  50            push   eax
  0067e62b  e840290000    call   0x680f70
  0067e630  3bc5          cmp    eax, ebp
  0067e632  7d0d          jge    0x67e641
  0067e634  3d02400080    cmp    eax, 0x80004002
  0067e639  7406          je     0x67e641
  0067e63b  50            push   eax
  0067e63c  e8dfe01500    call   0x7dc720
  0067e641  55            push   ebp
  0067e642  55            push   ebp
  0067e643  6800005940    push   0x40590000  ; IMM 0x40590000  LITERAL: float 100.0f
  0067e648  55            push   ebp
  0067e649  b9584fac00    mov    ecx, 0xac4f58
  0067e64e  e80d44fcff    call   0x642a60
  0067e653  32d2          xor    dl, dl
  0067e655  8b4c2420      mov    ecx, dword ptr [esp + 0x20]
  0067e659  e8d2000000    call   0x67e730
  0067e65e  8b442414      mov    eax, dword ptr [esp + 0x14]
  0067e662  3bc5          cmp    eax, ebp
  0067e664  750e          jne    0x67e674
  0067e666  6803400080    push   0x80004003  ; IMM 0x80004003  LITERAL: HRESULT E_POINTER
  0067e66b  e8b0e01500    call   0x7dc720
  0067e670  8b442414      mov    eax, dword ptr [esp + 0x14]
  0067e674  8b08          mov    ecx, dword ptr [eax]
  0067e676  55            push   ebp
  0067e677  50            push   eax
  0067e678  ff5110        call   dword ptr [ecx + 0x10]
  0067e67b  6810c1b000    push   0xb0c110  ; IMM 0xb0c110  LITERAL: NO_FILE_BYTES (VA in zero-fill / uninitialized data)
  0067e680  e8ab0b0500    call   0x6cf230
  0067e685  e8966a0000    call   0x685120
  0067e68a  b9e8f78700    mov    ecx, 0x87f7e8
  0067e68f  e80c1d0500    call   0x6d03a0
  0067e694  bb01000000    mov    ebx, 1
  0067e699  b9e8f78700    mov    ecx, 0x87f7e8
  0067e69e  53            push   ebx
  0067e69f  e84c1e0500    call   0x6d04f0
  0067e6a4  b9e8f78700    mov    ecx, 0x87f7e8
  0067e6a9  e882d60200    call   0x6abd30
  0067e6ae  e84d460a00    call   0x722d00
  0067e6b3  e8883b0a00    call   0x722240
  0067e6b8  b9e8f78700    mov    ecx, 0x87f7e8
  0067e6bd  e81e96fdff    call   0x657ce0
  0067e6c2  8acb          mov    cl, bl
  0067e6c4  881d5ceda800  mov    byte ptr [0xa8ed5c], bl
  0067e6ca  881d78e3a800  mov    byte ptr [0xa8e378], bl
  0067e6d0  e81b5c0000    call   0x6842f0
  0067e6d5  e816f80a00    call   0x72def0
  0067e6da  56            push   esi
  0067e6db  6800d68300    push   0x83d600  ; IMM 0x83d600  LITERAL: escaped bytes: LOADING GAME [%s] - Complete\n\n\x00\x00\nLOADING
  0067e6e0  e8fb81d8ff    call   0x4068e0
  0067e6e5  8b442428      mov    eax, dword ptr [esp + 0x28]
  0067e6e9  83c408        add    esp, 8
  0067e6ec  3bc5          cmp    eax, ebp
  0067e6ee  7406          je     0x67e6f6
  0067e6f0  8b10          mov    edx, dword ptr [eax]
  0067e6f2  50            push   eax
  0067e6f3  ff5208        call   dword ptr [edx + 8]
  0067e6f6  8b442414      mov    eax, dword ptr [esp + 0x14]
  0067e6fa  3bc5          cmp    eax, ebp
  0067e6fc  7406          je     0x67e704
  0067e6fe  8b08          mov    ecx, dword ptr [eax]
  0067e700  50            push   eax
  0067e701  ff5108        call   dword ptr [ecx + 8]
  0067e704  8b44241c      mov    eax, dword ptr [esp + 0x1c]
  0067e708  3bc5          cmp    eax, ebp
  0067e70a  7406          je     0x67e712
  0067e70c  8b10          mov    edx, dword ptr [eax]
  0067e70e  50            push   eax
  0067e70f  ff5208        call   dword ptr [edx + 8]
  0067e712  8b442418      mov    eax, dword ptr [esp + 0x18]
  0067e716  3bc5          cmp    eax, ebp
  0067e718  7406          je     0x67e720
  0067e71a  8b08          mov    ecx, dword ptr [eax]
  0067e71c  50            push   eax
  0067e71d  ff5108        call   dword ptr [ecx + 8]
  0067e720  5f            pop    edi
  0067e721  5e            pop    esi
  0067e722  8ac3          mov    al, bl
  0067e724  5d            pop    ebp
  0067e725  5b            pop    ebx
  0067e726  81c408050000  add    esp, 0x508
  0067e72c  c3            ret    

### push 立即数字面量解析表

| 地址 | 字节 | 立即数 | 解析 |
|---|---|---|---|
| 0067e44d | 6820d68300 | 0x83d620 | escaped bytes: \nLOADING GAME [%s]\n\x00Read  (newline-prefixed LOADING GAME [%s] string) |
| 0067e470 | 6a40 | 0x40 | NO_FILE_BYTES (VA in zero-fill / uninitialized data) |
| 0067e475 | 6aff | 0xffffffff | NO_FILE_BYTES (VA in zero-fill / uninitialized data) |
| 0067e496 | 6a12 | 0x12 | NO_FILE_BYTES (VA in zero-fill / uninitialized data) |
| 0067e4ed | 6810c1b000 | 0xb0c110 | NO_FILE_BYTES (VA in zero-fill / uninitialized data) |
| 0067e502 | 6a40 | 0x40 | NO_FILE_BYTES (VA in zero-fill / uninitialized data) |
| 0067e505 | 6aff | 0xffffffff | NO_FILE_BYTES (VA in zero-fill / uninitialized data) |
| 0067e523 | 6a20 | 0x20 | NO_FILE_BYTES (VA in zero-fill / uninitialized data) |
| 0067e553 | 6803400080 | 0x80004003 | HRESULT E_POINTER |
| 0067e569 | 6a10 | 0x10 | NO_FILE_BYTES (VA in zero-fill / uninitialized data) |
| 0067e56c | 68a8d58300 | 0x83d5a8 | UTF-16LE string: CONTENTS |
| 0067e5b4 | 68c07b8100 | 0x817bc0 | string:         À  |
| 0067e5b9 | 6a07 | 0x7 | NO_FILE_BYTES (VA in zero-fill / uninitialized data) |
| 0067e5bc | 6840957e00 | 0x7e9540 | binary GUID table: 68a18fb46f64d2119b7400104b972fe8 |
| 0067e5e3 | 6898d58300 | 0x83d598 | binary GUID: 8ed75c0d7064d2119b7400104b972fe8 |
| 0067e5ff | 6803400080 | 0x80004003 | HRESULT E_POINTER |
| 0067e643 | 6800005940 | 0x40590000 | float 100.0f |
| 0067e666 | 6803400080 | 0x80004003 | HRESULT E_POINTER |
| 0067e67b | 6810c1b000 | 0xb0c110 | NO_FILE_BYTES (VA in zero-fill / uninitialized data) |
| 0067e6db | 6800d68300 | 0x83d600 | escaped bytes: LOADING GAME [%s] - Complete\n\n\x00\x00\nLOADING |

## 3. 构造函数、load 与属性映射是否写 +0x3f0

构造函数 0x680ff0 的 objdump 真语义（唯一允许的 objdump 窗口 0x680ff0..0x681051）：

  680ff0:	8b c1                	mov    eax,ecx
  680ff2:	33 c9                	xor    ecx,ecx
  680ff4:	89 08                	mov    DWORD PTR [eax],ecx
  680ff6:	89 48 04             	mov    DWORD PTR [eax+0x4],ecx
  680ff9:	c7 80 88 01 00 00 ff 	mov    DWORD PTR [eax+0x188],0xffffffff
  681000:	ff ff ff
  681003:	89 88 8c 01 00 00    	mov    DWORD PTR [eax+0x18c],ecx
  681009:	89 88 f0 03 00 00    	mov    DWORD PTR [eax+0x3f0],ecx
  68100f:	66 89 48 08          	mov    WORD PTR [eax+0x8],cx
  681013:	66 89 88 08 01 00 00 	mov    WORD PTR [eax+0x108],cx
  68101a:	88 88 90 01 00 00    	mov    BYTE PTR [eax+0x190],cl
  681020:	88 88 94 02 00 00    	mov    BYTE PTR [eax+0x294],cl
  681026:	88 88 d4 02 00 00    	mov    BYTE PTR [eax+0x2d4],cl
  68102c:	89 88 d8 03 00 00    	mov    DWORD PTR [eax+0x3d8],ecx
  681032:	89 88 dc 03 00 00    	mov    DWORD PTR [eax+0x3dc],ecx
  681038:	89 88 e0 03 00 00    	mov    DWORD PTR [eax+0x3e0],ecx
  68103e:	89 88 e4 03 00 00    	mov    DWORD PTR [eax+0x3e4],ecx
  681044:	89 88 e8 03 00 00    	mov    DWORD PTR [eax+0x3e8],ecx
  68104a:	89 88 ec 03 00 00    	mov    DWORD PTR [eax+0x3ec],ecx
  681050:	c3                   	ret

关键零填：

  681009:	89 88 f0 03 00 00    	mov    DWORD PTR [eax+0x3f0],ecx

其中 ecx=0 来自 0x680ff2 的 33c9 xor ecx,ecx，所以 0x681009 写入的是 0。

insn.tsv 在 0x680ff9 起失步，以下逐条为 TSV 解码垃圾，必须以 objdump 为准：

  00680ff9  c7            .byte  0xc7
  00680ffa  80            .byte  0x80
  00680ffb  8801          mov    byte ptr [ecx], al
  00680ffd  0000          add    byte ptr [eax], al
  00680fff  ff            .byte  0xff
  00681000  ff            .byte  0xff
  00681001  ff            .byte  0xff
  00681002  ff89888c0100  dec    dword ptr [ecx + 0x18c88]
  00681008  008988f00300  add    byte ptr [ecx + 0x3f088], cl
  0068100e  006689        add    byte ptr [esi - 0x77], ah
  00681011  48            dec    eax
  00681012  086689        or     byte ptr [esi - 0x77], ah
  00681015  8808          mov    byte ptr [eax], cl
  00681017  0100          add    dword ptr [eax], eax
  00681019  008888900100  add    byte ptr [eax + 0x19088], cl
  0068101f  008888940200  add    byte ptr [eax + 0x29488], cl
  00681025  008888d40200  add    byte ptr [eax + 0x2d488], cl
  0068102b  008988d80300  add    byte ptr [ecx + 0x3d888], cl
  00681031  008988dc0300  add    byte ptr [ecx + 0x3dc88], cl
  00681037  008988e00300  add    byte ptr [ecx + 0x3e088], cl
  0068103d  008988e40300  add    byte ptr [ecx + 0x3e488], cl
  00681043  008988e80300  add    byte ptr [ecx + 0x3e888], cl
  00681049  008988ec0300  add    byte ptr [ecx + 0x3ec88], cl
  0068104f  00c3          add    bl, al

属性映射 0x6823d0..0x6829a0 与 load 0x681840..0x682a00 内的计算偏移写：

  00681c52  8937          mov    dword ptr [edi], esi
  00681ce8  893b          mov    dword ptr [ebx], edi
  00681d85  8937          mov    dword ptr [edi], esi
  00681e24  8937          mov    dword ptr [edi], esi
  00681eb8  8907          mov    dword ptr [edi], eax
  00682006  c70700000000  mov    dword ptr [edi], 0
  00682090  c70700000000  mov    dword ptr [edi], 0
  0068216f  c60300        mov    byte ptr [ebx], 0
  00682254  66c7070000    mov    word ptr [edi], 0
  0068230a  c60700        mov    byte ptr [edi], 0
  006823ea  66c7070000    mov    word ptr [edi], 0
  006824c4  c70700000000  mov    dword ptr [edi], 0
  0068258a  c70700000000  mov    dword ptr [edi], 0
  00682621  8917          mov    dword ptr [edi], edx

这些写入均通过调用方传入的 edi 输出缓冲区，不存在 mov [ecx+edx],eax 或
mov [reg+reg*4+disp],eax 形态，也不存在任何 0x3f0 引用。

id=2 / id=3 映射证据：

  0068131d  8d5608        lea    edx, [esi + 8]
  00681320  52            push   edx
  00681321  6a02          push   2
  00681323  50            push   eax
  00681324  8bce          mov    ecx, esi
  00681326  e875160000    call   0x6829a0
  0068132b  8bd8          mov    ebx, eax
  0068132d  85db          test   ebx, ebx
  0068132f  7d1b          jge    0x68134c
  00681331  8b442414      mov    eax, dword ptr [esp + 0x14]
  00681335  85c0          test   eax, eax
  00681337  0f84b5040000  je     0x6817f2
  0068133d  8b08          mov    ecx, dword ptr [eax]
  0068133f  50            push   eax
  00681340  ff5108        call   dword ptr [ecx + 8]
  00681343  5f            pop    edi
  00681344  5e            pop    esi
  00681345  8bc3          mov    eax, ebx
  00681347  5d            pop    ebp
  00681348  5b            pop    ebx
  00681349  c20400        ret    4
  0068134c  8b442414      mov    eax, dword ptr [esp + 0x14]
  00681350  8d9608010000  lea    edx, [esi + 0x108]
  00681356  52            push   edx
  00681357  6a03          push   3
  00681359  50            push   eax
  0068135a  8bce          mov    ecx, esi
  0068135c  e83f160000    call   0x6829a0
  0068188d  8d94241c010000  lea    edx, [esp + 0x11c]
  00681894  52            push   edx
  00681895  6a02          push   2
  00681897  50            push   eax

0x681321 push 2 对应 [esi+8]；0x681357 push 3 对应 [esi+0x108]；
0x681895 push 2 对应 0x681840 栈上 [esp+0x11c]。
三者都不映射到 +0x3f0。

## 4. +0x3f0 写入与读取全语料普查

写入总数 5：

  006812c4  8981f0030000  mov    dword ptr [ecx + 0x3f0], eax
  006f2f7f  899ef0030000  mov    dword ptr [esi + 0x3f0], ebx
  006f4393  899ef0030000  mov    dword ptr [esi + 0x3f0], ebx
  006ff0f8  898ef0030000  mov    dword ptr [esi + 0x3f0], ecx
  00711df8  899ef0030000  mov    dword ptr [esi + 0x3f0], ebx

读取总数 12：

  0043e174  8b85f0030000  mov    eax, dword ptr [ebp + 0x3f0]
  0051ecc4  ff92f0030000  call   dword ptr [edx + 0x3f0]
  0051ecd3  ff90f0030000  call   dword ptr [eax + 0x3f0]
  0051f74d  ff90f0030000  call   dword ptr [eax + 0x3f0]
  006812d0  8b81f0030000  mov    eax, dword ptr [ecx + 0x3f0]
  0068158d  8b96f0030000  mov    edx, dword ptr [esi + 0x3f0]
  006817fb  8b96f0030000  mov    edx, dword ptr [esi + 0x3f0]
  00681b70  8d93f0030000  lea    edx, [ebx + 0x3f0]
  00682103  8d93f0030000  lea    edx, [ebx + 0x3f0]
  006f767a  ff92f0030000  call   dword ptr [edx + 0x3f0]
  0070dd52  ff90f0030000  call   dword ptr [eax + 0x3f0]
  0073c9bc  8b85f0030000  mov    eax, dword ptr [ebp + 0x3f0]

其中 call 类读取 5 处（属别类虚调用）：0051ecc4, 0051ecd3, 0051f74d, 006f767a, 0070dd52

本对象同类写只有 0x6812c4；其余 4 处 0x6f2f7f / 0x6f4393 / 0x6ff0f8 / 0x711df8 属别的类。

setter 0x6812c0 调用者：0x67d006
ctor 0x680ff0 调用者：0x559f17, 0x67cf6b, 0x67e461
getter 0x6812d0 调用者：0x559f9f, 0x67e4e3
load 0x681840 调用者：0x67e4ca, 0x67fd84

## 5. 反控断言

1. 函数 0x67e440..0x67e72c 内写 0xa8b238 的指令共 1 条：0067e4e8。
   0x67e4e8 前后无第二个写站点。
2. 0x83d620 全语料引用共 1 处：0067e44d。
3. +0x3f0 读点 12 处，其中 call 类 5 处；写点 5 处，本类唯一写 0x6812c4。
4. 0x67cff8 mov edx,[0xa8b238] / 0x67d006 call 0x6812c0 是 SAVE 路径；
   LOADING GAME 路径只调用 getter 0x6812d0，不调用 setter 0x6812c0。

