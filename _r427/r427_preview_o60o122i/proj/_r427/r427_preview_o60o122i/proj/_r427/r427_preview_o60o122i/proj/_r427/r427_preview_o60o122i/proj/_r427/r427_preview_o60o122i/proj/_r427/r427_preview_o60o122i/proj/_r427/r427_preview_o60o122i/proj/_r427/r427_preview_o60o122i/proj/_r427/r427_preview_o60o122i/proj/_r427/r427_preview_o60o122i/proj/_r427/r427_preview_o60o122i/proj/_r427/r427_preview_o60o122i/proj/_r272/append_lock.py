import hashlib, time
SEC = """
## RI · R17 第 272 轮（2026-12-01）· 导入表定性：0x7e10d0 / 0x7e1394 = KERNEL32 / USER32 的 IAT 与导入名区（0x80f2f0 为影子副本），撤回 R271「四块 C++ 虚表」与「0x42c290 读 3 单元 6 槽」

**开局问题与判别观察.** R271 主结果 D/F 把 .rdata 0x7e10d0..0x7e1354（161 dword）与 0x80f2f0..0x80f574（161 dword）判为「典型 C++ 虚表/静态方法表块」。本轮先问：这两片到底是什么？判别观察：若为虚表，应存在 MSVC RTTI（vtable-4 → COL sig=0 → TypeDescriptor 名 .?AV…）且消费形态是 mov reg,[obj] / call [reg+k*4]；若为导入地址表，则应有 IMAGE_IMPORT_DESCRIPTOR 指向它、格子内是 IMAGE_IMPORT_BY_NAME 的 RVA。

**主结果 A（RTTI 线先失败，弃用）.** 全 .rdata 0x7e1000..0x812000 按 dword 扫，能解出 COL(sig=0)+名字以 .?AV 开头的虚表起点 **0** 个。正控 0x7ed500（R209 已证 ?AV?$VectorClass@USubzoneTrackingStruct@@@@）在我的解析器下同样返回 None——根因是 TypeDescriptor 名区在 .data 0x82ab00、COL 的 ptd 字段在 .rdata，我的跨节归属检查把它当失败。故本轮不以 RTTI 作任何判据。

**主结果 B（决定性：导入目录指向这两片）.** DataDirectory[1] RVA=0x7955c0 → VA 0xb955c0，落在追加的 **.detour** 节（VA 0xb93000 / vsz 0x2718 / raw 0x497000 / rawsz 0x3000）。16 条 IMAGE_IMPORT_DESCRIPTOR 的 Name / OriginalFirstThunk / FirstThunk **全部是 RVA**（+0x400000 才解出 dll 名；按 VA 读全是乱码——这是 R271 没能识别该表的直接原因）。16 个 FirstThunk：0x7e1000 / 0x7e1028 / 0x7e1048 / 0x7e1050 / 0x7e1058 / 0x7e10b4 / **0x7e10d0** / 0x7e135c / 0x7e138c / **0x7e1394** / 0x7e1518 / 0x7e1528 / 0x7e1540 / 0x7e1590 / 0x7e15c8 / 0xb93758。dll 序：xyr / KERNEL32 / USER32 / GDI32 / ADVAPI32 / SHELL32 / ole32 / OLEAUT32 / WINMM / WSOCK32 / DDRAW / DSOUND / VERSION / COMCTL32 / IMM32 / binkw32。**0x7e10d0 = KERNEL32 的 IAT（162 thunk）、0x7e1394 = USER32 的 IAT（96 thunk）**。

**主结果 C（独立佐证：IAT 目录）.** DataDirectory[12] RVA=0x3e1000 size=0x608 → VA 0x7e1000..0x7e1608，正好覆盖上述 15 个 .rdata FirstThunk。.detour 头 dword[8]=0x3e1000、dword[9]=0x608 与之逐位相同；另 dword[4]=0x40f0e0（文件偏移 → VA 0x80f0e0）、dword[5]=0x140=320=16×20、dword[10]=0x793000、dword[11]=0x108（节内内嵌 DOS 头的 e_lfanew）。descriptor 口径互斥检验：VA 读 16/16 乱码、RVA 读 16/16 全解，口径唯一。

**主结果 D（格子里的值是 hint/name 的 RVA，不是代码地址）.** 258 个格子（162+96）的值 +0x400000 后全部落在 .rdata 0x80f828..0x811064，**258/258 解得可打印 ASCII 名**，且与 .detour 导入表同 index 的 OFT 名 **258/258 完全一致**（mismatch 0）。首三项 0x7e10d0=0x0040fbb6 → hint 707 VirtualProtect / 0x7e10d4=0x0040fbe8 → hint 349 GetSystemTime / 0x7e10d8=0x0040fbf8 → hint 397 GlobalMemoryStatus；末项 0x7e1354=0x00411044 → hint 303 GetNumberOfConsoleInputEvents。四区合计 **516/516** 可打印；负控非导入区 0x7e1610（7 dword）+0x7e5b70（180 dword）得 **0/187**。

**主结果 E（影子副本与 DAT 表）.** 0x80f2f0 起与 0x7e10d0 起偏移 0x2e220 逐字节相同（162 dword / 96 dword / 整段 0x5c8 三口径全 True）。.data 0x80f0e0 另有 16 条 descriptor 表（DAT，按 dll 名排序、OFT 指向影子名字、FT 指回原 IAT），与 .detour 的 DET（按 first-thunk 排序）不是同一表的两份拷贝。全映像 dword 精确搜 0x80f0e0 / 0x80f2f0 / 0x80f220 **各 0 引用**（判据只覆盖「精确等于表首」）。

**主结果 F（撤回 R271 三处 + 更强替代）.** (F1) 撤回「四块为 C++ 虚表/静态方法表」。(F2) 撤回「单函数读 ≥3 单元者仅 1 个（0x42c290，3 单元 6 槽）」：0x42c290..0x42c8ed 共 508 条指令，绝对数据操作数 6 个去重 5 个（0x7e1748 / 0x7e2800 / 0x7e3810 / 0x7e3818 / 0x87f858），命中单元槽 **0**；寄存器携带槽地址 0；[reg+disp] 解析到槽 0；正控 0x4af540 同判据得 6 条（0x8a0790/94/98 各 2）、负控 0x401000 起 0x400 字节 0 条。真正命中在 [0x42c000,0x42e000) 只有 8 条，全在 **0x42d214 起的另一函数**，读 0x89c278（单元 375 pos10）与 0x89c27a（pos11），单一单元。(F3) 按 capstone access 位区分读写并排除构造体后重算：slot 操作数 READ=6491 / WRITE=2521，体外在 **2201 站点 / 327 槽 / 83 单元**（与 R271 三数逐数吻合）；把 2201 站点按可达性校验的函数起点归属后得 **634 个读者函数、每个函数读的单元数恒为 1**（直方图 {1:634}，2 站点未归属，0x42c290 不在归属表）⇒ R271 的定性（无按单元遍历的消费者）由「1 个函数读 3 单元」升级为 634 函数各读 1 单元的更强证据。

**主结果 G（保留 24 处清单、剔除 14 处）.** 「表外 24 处 dword 指向 17 个构造项」计数成立（复现 total 24 / distinct 17）；其中 14 处（7 项）落在四个导入名区须剔除，余 **10 处 10 项**：0x50c7e4(.text,项 2728)、0x80f0e0、0x80f11c、0x80f1a8(.rdata)、0x86e1cc、0x870dbc、0x871450、0x871fc4、0x872da4(.data)、0xb7b5c8(.rsrc)。

**主结果 H（7 处格值撞构造项是密度巧合）.** 258 格值落在 [0x40f828,0x411064] 的 1552 个对齐 dword，窗口内 44 个构造项（0.028/dword），随机期望 258×0.028 = **7.31**，实测 **7**；若散在整段 .text（0.0039/dword）期望仅 1.00。判别点在机制而非计数：RVA 读法强制 258/258 可解名，代码地址读法无解释。

**次结果（R272-B 执行卡，主会话逐条复算采纳）.** 0x87beb8 文件初值 0x007c8f46（.data 文件区 [0x812000,0x87e000) 内），全 .text 1 394 444 条指令写命中 **0**；唯一读站点 0x7cbdaf 的 a1 b8 be 87 00，R271 写的 0x7cbdb0 是该指令第 2 字节的错位解码（自 0x7cbdb0 起解出 b8 be 87 00 = mov eax,0x87be）。0x8610b4..0x8650b8 = 16388 字节 / **4097 个 f32**，严格单调（0.0 / 0.0244085044 / … / 1.5607948303），写命中 0；5 处读者全为 fld dword ptr [eax*4+0x8610b4]（0x4cadff / 0x4caea7 / 0x4cb399 / 0x4cb439 / 0x4cb49b，字节 d9 04 85 b4 10 86 00 全同）；atan(i·k) 单闭式 k=0.0244133528486 时全表最大残差 1.644e-06（i=3720），f32 在该量级 ulp≈2.2e-16 ⇒ 不是量化误差；四段各自反解 k 得 0.0244133528 / 0.0244127436 / 0.0244117571 / 0.0244105363，段内残差降到 4.7e-07 ⇒ 更像分段线性倒数表。0x8650b8 后是步长 0x200 的整数等差表（0x3cc7fe84 / 0 / 0x1ff / 0x3ff / 0x5ff / …）。

**负控.** N1 RTTI 解析器正控失败故全弃（避免单工具假 0）；N2 导入名解码器非导入区 0/187；N3 「同 RVA +0x40」负控仍有 189/258 可打印 ⇒ 该判据偏松，真正过硬的是「与 .detour 名字逐项一致」；N4 descriptor 的 VA/RVA 口径互斥；N5 0x42c290 读判据配正控 0x4af540（6 命中）与负控 0x401000（0 命中）。

**自抓错 5 条.** ①m1 初版以 RTTI 为主判据，正控 None 时直接给出「全镜像 0 虚表」的错结论；②m2 首版单遍 detail 扫描未加 -u，输出被管道缓冲，两次误判挂死并 pkill，实际 140.9 s 可完成 1 394 444 条指令；③m13 首版把「操作数触碰槽格」一律当读（9012 条，混入 4537 条构造写站点）且用未经可达性校验的近邻函数起点，得「无函数读 ≥3 单元」；m15 改按 access 位区分读写得 6491/2521；④m14 首版在读判据里同时用 access 与助记符白名单互相覆盖，输出停在首行，整体弃用；⑤m3 的回溯函数起点依赖「向后找 CC/90 填充」，在无填充的数字密集代码上挂住被 kill，该脚本结论作废、未进任何断言。

**未取得.** (a) .detour 由谁/何时追加，静态不可判；(b) DAT 表与影子区的 0 引用只覆盖「精确等于表首」，计算访问（[reg+disp] / push 立即数 / memcpy 长度来源）未排除；(c) IAT 的「先 load 后 call」形态未做两指令窗口分类——已测得 4798 条绝对引用（call 3458 / mov 960 / jmp 380），371 个格子全部被引用、无未引用格子；(d) 252 单元业务语义仍未绑定。

**子代理.** #907 hy4 免费 / exec（R272-A 单元槽读侧消费链）/ #908 hy4 免费 / exec（R272-B 两处无写者数据区）/ #910 deepseek / audit（R272-C 只读复核）。派单时 MAX_SUBAGENTS 实测 3~4，并发峰值 3，全程未超额。
"""

p = 'lead/LEAD_LOCK'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == '007ff9e008b86055f4764222cf665aab6f9890ae7368f9da044691d93a84ec6c', 'sha mismatch'
assert old.count(b'\r') == 137, 'CR mismatch'
assert old.endswith(b'\n')
bak = 'R17_LEAD_BASELINE/LEAD_LOCK.before_r272_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
new = old + SEC.lstrip('\n').encode('utf-8')
with open(p, 'wb') as f:
    f.write(new)
rb = open(p, 'rb').read()
print('BAK', bak)
print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'), 'bytes', len(rb))
assert rb.count(b'\r') == 137
assert rb.startswith(old)
print('OK CR=137')
