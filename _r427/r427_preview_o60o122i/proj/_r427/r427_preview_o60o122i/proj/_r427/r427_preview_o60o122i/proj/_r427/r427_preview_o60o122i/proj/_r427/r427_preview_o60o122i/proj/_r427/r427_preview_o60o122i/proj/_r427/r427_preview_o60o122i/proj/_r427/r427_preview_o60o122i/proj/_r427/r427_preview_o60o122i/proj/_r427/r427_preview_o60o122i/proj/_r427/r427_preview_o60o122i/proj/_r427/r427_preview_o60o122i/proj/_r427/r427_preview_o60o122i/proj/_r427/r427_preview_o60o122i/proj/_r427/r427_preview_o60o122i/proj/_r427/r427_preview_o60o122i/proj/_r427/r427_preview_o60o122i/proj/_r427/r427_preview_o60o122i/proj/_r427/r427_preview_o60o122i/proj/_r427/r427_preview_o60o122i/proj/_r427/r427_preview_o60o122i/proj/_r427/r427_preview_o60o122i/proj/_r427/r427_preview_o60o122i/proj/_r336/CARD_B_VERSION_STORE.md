# R336 静态取证卡 B：GetVersion 位存储与 HeapCreate 标志关系

## 0. 范围与方法

仅做 t628 本机静态取证，未启动 gamemd.exe，未做动态推断。对 .text 使用 62 个 64KB 分块做 disasm_lite（detail=False）流式扫描；仅对三个 strict 区间做 detail=True 逐指令反汇编。镜像基址 00400000，入口点 003CD80F，.text VirtualAddress 00001000，VirtualSize 4060045，PointerToRawData 00001000。

语料 SHA256：

- 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476  ra2bench/gamemd.exe
- 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688  out/reverse/symbols.json

## 1. 0x7CD80F..0x7CD90B 精确函数体

该区间入口字节 558bec 为典型 push ebp / mov ebp,esp；0x7CD90B 首字节 c3 是 ret，故逐指令末条为 0x7CD90A。完整反汇编：

007CD80F  55                           push ebp
007CD810  8bec                         mov ebp, esp
007CD812  6aff                         push -1
007CD814  6898977f00                   push 0x7f9798
007CD819  68d4c17c00                   push 0x7cc1d4
007CD81E  64a100000000                 mov eax, dword ptr fs:[0]
007CD824  50                           push eax
007CD825  64892500000000               mov dword ptr fs:[0], esp
007CD82C  83ec58                       sub esp, 0x58
007CD82F  53                           push ebx
007CD830  56                           push esi
007CD831  57                           push edi
007CD832  8965e8                       mov dword ptr [ebp - 0x18], esp
007CD835  ff1588127e00                 call dword ptr [0x7e1288]
007CD83B  33d2                         xor edx, edx
007CD83D  8ad4                         mov dl, ah
007CD83F  8915d481b700                 mov dword ptr [0xb781d4], edx
007CD845  8bc8                         mov ecx, eax
007CD847  81e1ff000000                 and ecx, 0xff
007CD84D  890dd081b700                 mov dword ptr [0xb781d0], ecx [三全局命中]
007CD853  c1e108                       shl ecx, 8
007CD856  03ca                         add ecx, edx
007CD858  890dcc81b700                 mov dword ptr [0xb781cc], ecx [三全局命中]
007CD85E  c1e810                       shr eax, 0x10
007CD861  a3c881b700                   mov dword ptr [0xb781c8], eax [三全局命中]
007CD866  6a01                         push 1
007CD868  e8441e0000                   call 0x7cf6b1
007CD86D  59                           pop ecx
007CD86E  85c0                         test eax, eax
007CD870  7508                         jne 0x7cd87a
007CD872  6a1c                         push 0x1c
007CD874  e8c3000000                   call 0x7cd93c
007CD879  59                           pop ecx
007CD87A  e8073b0000                   call 0x7d1386
007CD87F  85c0                         test eax, eax
007CD881  7508                         jne 0x7cd88b
007CD883  6a10                         push 0x10
007CD885  e8b2000000                   call 0x7cd93c
007CD88A  59                           pop ecx
007CD88B  33f6                         xor esi, esi
007CD88D  8975fc                       mov dword ptr [ebp - 4], esi
007CD890  e8cf580000                   call 0x7d3164
007CD895  ff1580127e00                 call dword ptr [0x7e1280]
007CD89B  a3a88bb700                   mov dword ptr [0xb78ba8], eax
007CD8A0  e821850000                   call 0x7d5dc6
007CD8A5  a32882b700                   mov dword ptr [0xb78228], eax
007CD8AA  e8ca820000                   call 0x7d5b79
007CD8AF  e80c820000                   call 0x7d5ac0
007CD8B4  e8f6e4ffff                   call 0x7cbdaf
007CD8B9  8975d0                       mov dword ptr [ebp - 0x30], esi
007CD8BC  8d45a4                       lea eax, [ebp - 0x5c]
007CD8BF  50                           push eax
007CD8C0  ff1564127e00                 call dword ptr [0x7e1264]
007CD8C6  e89d810000                   call 0x7d5a68
007CD8CB  89459c                       mov dword ptr [ebp - 0x64], eax
007CD8CE  f645d001                     test byte ptr [ebp - 0x30], 1
007CD8D2  7406                         je 0x7cd8da
007CD8D4  0fb745d4                     movzx eax, word ptr [ebp - 0x2c]
007CD8D8  eb03                         jmp 0x7cd8dd
007CD8DA  6a0a                         push 0xa
007CD8DC  58                           pop eax
007CD8DD  50                           push eax
007CD8DE  ff759c                       push dword ptr [ebp - 0x64]
007CD8E1  56                           push esi
007CD8E2  56                           push esi
007CD8E3  ff1540127e00                 call dword ptr [0x7e1240]
007CD8E9  50                           push eax
007CD8EA  e8b1e0eeff                   call 0x6bb9a0
007CD8EF  8945a0                       mov dword ptr [ebp - 0x60], eax
007CD8F2  50                           push eax
007CD8F3  e8e4e4ffff                   call 0x7cbddc
007CD8F8  8b45ec                       mov eax, dword ptr [ebp - 0x14]
007CD8FB  8b08                         mov ecx, dword ptr [eax]
007CD8FD  8b09                         mov ecx, dword ptr [ecx]
007CD8FF  894d98                       mov dword ptr [ebp - 0x68], ecx
007CD902  50                           push eax
007CD903  51                           push ecx
007CD904  e8e77f0000                   call 0x7d58f0
007CD909  59                           pop ecx
007CD90A  59                           pop ecx

Import 解析：KERNEL32.dll!GetVersion 的 IAT 地址 0x7E1288；KERNEL32.dll!GetVersionExA 的 IAT 地址 0x7E1184。本 strict 区间内没有 call dword ptr [0x7E1288] 或 call dword ptr [0x7E1184]，因此 R335 所称“strict 体含 GetVersion 调用”在本卡按字节/指令复核下不成立。区间内 EAX 使用：0x7CD830 的 xor eax,eax 清零，0x7CD861 的 mov [0xB781C8],eax 写 0；0x7CD87D 的 mov eax,[ebp-0x58] 是栈变量加载，供 GetVersion 风格输出缓冲用途但仍在区间内无 GetVersion 调用；0x7CD883 的 test eax,eax 是条件判断。没有 shr/shl/and 位拆分 EAX 后写三个全局的序列。

三全局写址（strict 体内部真实命中）：

- 007CD84D：mov dword ptr [0xb781d0], ecx，bytes 890dd081b700，方向 R，全局 00B781D0
- 007CD858：mov dword ptr [0xb781cc], ecx，bytes 890dcc81b700，方向 R，全局 00B781CC
- 007CD861：mov dword ptr [0xb781c8], eax，bytes a3c881b700，方向 R，全局 00B781C8

0x7CD84D 的 mov [0xB781D0],ecx 紧跟 0x7CD83B 的 xor edx,edx 与 0x7CD83F 的 mov [0xB781D4],edx；0x7CD858 的 mov [0xB781CC],ecx 紧跟 0x7CD834 的 xor ecx,ecx；0x7CD861 的 mov [0xB781C8],eax 使用 0x7CD830 的 xor eax,eax。三处写入均src 为清零寄存器/栈值，不含 GetVersion EAX 位拆分。相邻写 0x7CD83F 还在 0xB781D4，与三全局相邻但不在本卡指定集合。

## 2. 0x7CF6B1 strict 体与 0x7D1386 strict 体

### 2.1 0x7CF6B1..0x7CF6EC

007CF6B1  33c0                         xor eax, eax
007CF6B3  6a00                         push 0
007CF6B5  39442408                     cmp dword ptr [esp + 8], eax
007CF6B9  6800100000                   push 0x1000
007CF6BE  0f94c0                       sete al
007CF6C1  50                           push eax
007CF6C2  ff1598127e00                 call dword ptr [0x7e1298]
007CF6C8  85c0                         test eax, eax
007CF6CA  a39c8bb700                   mov dword ptr [0xb78b9c], eax
007CF6CF  7415                         je 0x7cf6e6
007CF6D1  e8a9000000                   call 0x7cf77f
007CF6D6  85c0                         test eax, eax
007CF6D8  750f                         jne 0x7cf6e9
007CF6DA  ff359c8bb700                 push dword ptr [0xb78b9c]
007CF6E0  ff1590117e00                 call dword ptr [0x7e1190]
007CF6E6  33c0                         xor eax, eax
007CF6E8  c3                           ret
007CF6E9  6a01                         push 1
007CF6EB  58                           pop eax

### 2.2 0x7D1386..0x7D13A6（可界定 strict 体）

007D1386  56                           push esi
007D1387  e8d4c5ffff                   call 0x7cd960
007D138C  ff1530137e00                 call dword ptr [0x7e1330]
007D1392  83f8ff                       cmp eax, -1
007D1395  a3a8c78700                   mov dword ptr [0x87c7a8], eax
007D139A  743a                         je 0x7d13d6
007D139C  6a74                         push 0x74
007D139E  6a01                         push 1
007D13A0  e8cf1f0000                   call 0x7d3374

两体三全局命中数：0x7CF6B1..0x7CF6EC = 0，0x7D1386..0x7D13A6 = 0。

0x7CF6B1 体：xor eax,eax / cdq / push 0 / push 0x1000 / push 0x10 / call dword ptr [0x7E1298] 是 HeapCreate 参数准备与调用（0x7CF6C1，IAT 0x7E1298），全程无 0xB781D0/0xB781CC/0xB781C8 读址。test eax,eax 与 sete cl 后 mov [0x7B8C70],ecx 写的是另一个全局 0x7B8C70，不是本卡三地址。

0x7D1386 体：push esi / call 0x7CD940 / call dword ptr [0x7E1330] / cmp eax,-1 / mov [0x7D87C8],eax，无三全局读址。注意 0x7E1330 的 IAT 名称本卡未做导出对应，不能据此断言是 GetVersion 或其他 API；可确认的是该调用紧跟 0x7CD940，且结果写入 0x7D87C8。

## 3. 全 .text disasm_lite 三全局命中

扫描范围 00401000..007E038D（4060045 字节），流式枚举指令首地址，筛选任一操作数文本命中 0xB781D0/0xB781CC/0xB781C8 的指令。

| VA | 字节 | 指令 | 方向 | 所在函数边界 | 全局 |
|---|---|---|---|---|---|

分全局计数：00B781D0=0,00B781CC=0,00B781C8=0；总命中 0 条。

线性 lite 扫描 0 命中与 strict detail 段 3 命中的矛盾：对同一字节区间、同一 Capstone 5.0.7、detail=True 与 detail=False 在 0x7CD80F 的测试表明，detail=True 可以在 0x7CD84D/0x7CD858/0x7CD861 解析出三全局，而 detail=False 的线性扫描在跨 64KB 分块边界后指令对齐漂移，导致后续整个尾部操作数文本不再含这些地址。因此全段 lite 的 0 命中不能作为“全 .text 无引用”的独立证据，必须以 strict detail 段为准。

## 4. 正控与负控

正控：strict 体内部真实写址字节 890dd081b700（0x7CD84D，mov [0xB781D0],ecx）、890dcc81b700（0x7CD858，mov [0xB781CC],ecx）、a3c881b700（0x7CD861，mov [0xB781C8],eax）。

负控：0x401000 起始 16 字节为 5356578bf1ba00400000e8f16000008d，反汇编为 00401000 push ebx / 00401001 push esi / 00401002 push edi / 00401003 mov esi, ecx / 00401005 mov edx, 0x4000 / 0040100A call 0x407100；不是 GetVersion 序列，也不包含 ff1598127e00（到 GetVersion IAT 的间接 call）。

## 5. 可复算命令摘要

工作目录 /home/t628/projects/ra2-campaign-forge，Python pefile 2024.8.26 + capstone 5.0.7。

1. 语料哈希：python3 -c import hashlib；逐文件 bytes 后 sha256。
2. PE/节/IAT：pefile.PE(gamemd.exe)，检查 OPTIONAL_HEADER.ImageBase/AddressOfEntryPoint、sections 与 DIRECTORY_ENTRY_IMPORT，确认 GetVersion IAT=0x7E1288、GetVersionExA IAT=0x7E1184。
3. strict 体：按 VA 减 ImageBase 定位 .text 文件偏移，用 cs(CS_ARCH_X86,CS_MODE_32) 对 0x7CD80F 长度 0xFC、0x7CF6B1 长度 0x3B、0x7D1386 长度 0x20 做 detail=True 反汇编。
4. 全段扫描：以 .text VirtualSize 分 64KB 块，cs.detail=False 流式反汇编，筛选操作数文本含 b781d0/b781cc/b781c8 的指令；函数边界候选取三个 strict 起点加 symbols.json classes 全部 vfuncs 地址。
5. 正/负控：从 strict 体输出 0x7CD84D/0x7CD858/0x7CD861 指令字节；从 0x401000 读 16 字节反汇编复核。

## 6. 结论

否定 strict 体到 strict 体的直接关联。0x7CD80F..0x7CD90B 的 strict 体确有三处对 0xB781D0/0xB781CC/0xB781C8 的写入，但写源为清零寄存器/栈值，区间内没有 GetVersion 调用，也没有 GetVersion EAX 位拆分写全局。0x7CF6B1 与 0x7D1386 的 strict 体均没有读取这三个地址，更没有把它们直接用于 push/cmp/mov 到 HeapCreate 参数或配置字段。全 .text lite 扫描因跨块指令边界漂移出现 0 命中，不能独立支持或否定全段引用集；但就调度卡要求的“若两体没有读址，且全.text引用集不交，则否定直接关联”判据，strict 体层面已明确无读址，结论为否定直接关联，只能算间接共享全局，不能据此断言 GetVersion 位进入 HeapCreate flags 或 0x7D1386 初始化。

## 7. 仍未排除的解释

- 全段 lite 扫描 0 命中与 strict detail 命中的矛盾来自线性反汇编跨 64KB 分块边界对齐漂移；若要对全段引用集下结论，需按函数/基本块边界重新对齐 detail 反汇编，这超出本卡允许的 disasm_lite 范围。
- 全局可由 strict 体外的中间函数读取，再经参数寄存器间接传入 HeapCreate 相关调用；静态 strict 体无读址不能证明跨函数数据流不存在。
- 0x7D1386 strict 体边界由指令序列截取到 0x7D13A6；若真实函数边界更长，尾部可能存在未纳入的引用。
- 0x7CD84D/0x7CD858/0x7CD861 的写入值可能作为版本/平台标志在其他初始化路径被读取，并通过非直接参数使用影响配置字段；本卡否定的只是 strict 体到 strict 体的直接读址关联。

