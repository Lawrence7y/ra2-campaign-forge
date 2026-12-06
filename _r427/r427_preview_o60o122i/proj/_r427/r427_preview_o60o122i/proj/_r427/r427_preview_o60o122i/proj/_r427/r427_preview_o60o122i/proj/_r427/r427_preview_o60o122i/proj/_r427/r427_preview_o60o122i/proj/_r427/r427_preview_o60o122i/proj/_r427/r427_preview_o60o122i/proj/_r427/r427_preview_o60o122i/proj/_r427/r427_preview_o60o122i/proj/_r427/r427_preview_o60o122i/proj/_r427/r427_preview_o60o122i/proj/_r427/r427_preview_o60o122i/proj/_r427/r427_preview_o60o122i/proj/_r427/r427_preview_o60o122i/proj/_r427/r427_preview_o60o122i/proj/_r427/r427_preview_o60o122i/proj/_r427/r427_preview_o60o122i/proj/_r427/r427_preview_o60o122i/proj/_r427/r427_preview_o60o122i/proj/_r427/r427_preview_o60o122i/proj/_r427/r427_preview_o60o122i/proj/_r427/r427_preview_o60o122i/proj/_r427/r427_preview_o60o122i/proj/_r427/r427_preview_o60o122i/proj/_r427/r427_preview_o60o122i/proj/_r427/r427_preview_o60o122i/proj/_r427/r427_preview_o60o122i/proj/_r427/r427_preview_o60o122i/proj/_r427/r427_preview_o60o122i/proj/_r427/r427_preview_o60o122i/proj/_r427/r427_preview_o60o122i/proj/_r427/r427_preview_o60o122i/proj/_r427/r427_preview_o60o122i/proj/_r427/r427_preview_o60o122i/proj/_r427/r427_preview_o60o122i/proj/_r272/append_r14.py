import hashlib, time, os
SEC = """
## 2.316 · R272 导入表定性：0x7e10d0 起两片是 KERNEL32/USER32 的导入名区与影子副本，非虚表；R271 三处结论撤回

**问题.** R271 把 .rdata 的 0x7e10d0..0x7e1354（161 dword）与 0x80f2f0..0x80f574（161 dword）判为「典型 C++ 虚表/静态方法表块」。判别观察：若为虚表，应有 MSVC RTTI（vtable-4 → CompleteObjectLocator）且消费形态为 `mov reg,[obj]; call [reg+k*4]`；若为导入地址表，则应有 IMAGE_IMPORT_DESCRIPTOR 指向它，且格子内是 IMAGE_IMPORT_BY_NAME 的 RVA。

**主结果 A（RTTI 线先失败，故改用行为证据）.** 全 .rdata 0x7e1000..0x812000 按 dword 扫，能解出 COL(sig=0)+TypeDescriptor(名以 .?AV 开头) 的虚表起点 **0** 个。正控 0x7ed500（R209 已证 ?AV?$VectorClass@USubzoneTrackingStruct@@@@）在我的解析器下也返回 None —— 根因是 TypeDescriptor 名区落在 .data 0x82ab00 而 COL 的 ptd 字段在 .rdata，跨节检查被误判为失败。故本轮不以 RTTI 为主判据，改为导入表结构证据。

**主结果 B（决定性：导入目录指向这两片）.** DataDirectory[1]（Import）RVA=0x7955c0 → VA 0xb955c0，落在追加的 **.detour** 节（VA 0xb93000 / VirtualSize 0x2718 / RawSize 0x3000 / raw 0x497000）。该表 16 条 IMAGE_IMPORT_DESCRIPTOR，其 Name / OriginalFirstThunk / FirstThunk 字段均为 **RVA**（+0x400000 才能解出 dll 名；直接按 VA 读得乱码——这正是 R271 未识别该表的直接原因）。16 个 FirstThunk：0x7e1000 / 0x7e1028 / 0x7e1048 / 0x7e1050 / 0x7e1058 / 0x7e10b4 / 0x7e10d0 / 0x7e135c / 0x7e138c / 0x7e1394 / 0x7e1518 / 0x7e1528 / 0x7e1540 / 0x7e1590 / 0x7e15c8 / 0xb93758。其中 **0x7e10d0 = KERNEL32 的 IAT（162 thunk）**，**0x7e1394 = USER32 的 IAT（96 thunk）**。

**主结果 C（独立佐证：DataDirectory[12]）.** IAT 目录 RVA=0x3e1000 size=0x608 → VA 0x7e1000..0x7e1608，正好覆盖上述 15 个 .rdata FirstThunk。.detour 头 dword[8]=0x3e1000、dword[9]=0x608 与之逐位相同；另 dword[4]=0x40f0e0（文件偏移 → VA 0x80f0e0）、dword[5]=0x140=320=16×20（一份 descriptor 表字节数）、dword[10]=0x793000（.detour 自身 RVA）、dword[11]=0x108（节内内嵌 DOS 头 e_lfanew）。descriptor 口径互斥检验：按 VA 读全为乱码，按 RVA 读 16/16 全解出 dll 名，口径唯一。

**主结果 D（格子里的值是 hint/name 的 RVA，不是代码地址）.** 258 个格子（162+96）的值全部 +0x400000 后落在 .rdata 0x80f828..0x811064，**258/258 解得可打印 ASCII 名**，且与 .detour 导入表同一 index 的 OFT 名 **258/258 完全一致**（mismatch 0）。前三：0x7e10d0=0x0040fbb6 → hint 707 VirtualProtect；0x7e10d4=0x0040fbe8 → hint 349 GetSystemTime；0x7e10d8=0x0040fbf8 → hint 397 GlobalMemoryStatus。末：0x7e1354=0x00411044 → hint 303 GetNumberOfConsoleInputEvents。四个区（0x7e10d0 162 / 0x7e1394 96 / 0x80f2f0 162 / 0x80f5b4 96）共 **516/516** 可打印；负控对非导入区 0x7e1610（7 dword）与 0x7e5b70（180 dword）解得 **0/187**。

**主结果 E（0x80f2f0 一片是影子副本且无引用）.** 0x80f2f0 起与 0x7e10d0 起偏移 0x2e220 处逐字节相同（162 / 96 / 整段 0x5c8 三口径全 True）。.data 0x80f0e0 另有一份 16 条 descriptor 表（DAT），其 OriginalFirstThunk 指向 0x80f2f0 这批影子名字，FirstThunk 仍指回 0x7e1xxx 原 IAT；DAT 按 dll 名排序、.detour 的 DET 按 first-thunk 排序，非同一表的两份拷贝。全映像 dword 精确搜 0x80f0e0 / 0x80f2f0 / 0x80f220 各 **0 引用**（该判据只覆盖「精确等于表首」，见未取得 (b)）。

**主结果 F（撤回 R271 三处）.** (F1) 撤回「四块为 C++ 虚表/静态方法表」：实测为导入名（hint/name）区与其影子副本。(F2) 撤回「单函数读 ≥3 单元者仅 1 个（0x42c290，3 单元 6 槽）」：0x42c290..0x42c8ed 共 508 条指令，绝对数据操作数 6 个去重 5 个（0x7e1748 / 0x7e2800 / 0x7e3810 / 0x7e3818 / 0x87f858），命中单元槽 **0**；寄存器携带槽地址 0；[reg+disp] 解析到槽 0。正控 0x4af540 同判据得 6 条读（0x8a0790/94/98 各 2），负控 0x401000 起 0x400 字节得 0 条。真正的槽读命中在 [0x42c000,0x42e000) 只有 8 条，全在 **0x42d214 起的另一函数**，读 0x89c278（单元 375 pos10）与 0x89c27a（pos11），单一单元。(F3) 撤回后重算读侧：按 capstone access 位区分读写并先排除构造体，slot 操作数 READ=6491 / WRITE=2521，体外在 **2201 站点 / 327 槽 / 83 单元**（与 R271 的 2201/327/83 逐数吻合），但把 2201 个站点按可达性校验的函数起点归属后得 **634 个读者函数，每个函数读的单元数恒为 1**（直方图 {1:634}，未归属 2 站点），0x42c290 根本不在归属表内。R271 的定性结论（不存在按单元遍历的业务消费者）由「1 个函数读 3 单元」升级为「634 个函数每个只读 1 单元」的更强证据。

**主结果 G（保留 R271 的 24 处清单，但剔除 14 处）.** 「表外 24 处 dword 指向 17 个构造项」的计数本身成立（复现 total 24 / distinct 17）。其中 **14 处（7 个构造项）落在上述四个导入名区**必须剔除；余 **10 处（10 个不同构造项）** 不受影响：0x50c7e4(.text,项 2728)、0x80f0e0、0x80f11c、0x80f1a8(.rdata)、0x86e1cc、0x870dbc、0x871450、0x871fc4、0x872da4(.data)、0xb7b5c8(.rsrc)。

**主结果 H（7 处「格值等于构造项地址」是密度巧合）.** 258 个格值落在 [0x40f828,0x411064] 共 1552 个对齐 dword，窗口内 44 个构造项（密度 0.028/dword），随机期望 258×0.028 = **7.31**，实测 **7**；若格值本应散在整段 .text（0.0039/dword）期望仅 1.00。判别点不在计数而在机制：RVA 读法**强制** 258/258 可解出 hint/name，代码地址读法对此无任何解释。

**次结果（R272-B 执行卡，经主会话复算采纳）.** (i) 0x87beb8 的文件初值 = 0x007c8f46（.data 文件支持区 [0x812000,0x87e000) 内），全 .text 1394444 条指令中写命中 **0**（四种写形式叠加态）；唯一读站点是 0x7cbdaf 的 a1 b8 be 87 00（mov eax,[0x87beb8]），R271 写的「0x7cbdb0」是同一 a1 指令第 2 字节的错位解码（自 0x7cbdb0 起解出 b8 be 87 00 = mov eax,0x87be）。(ii) 0x8610b4..0x8650b8 长 16388 字节 = **4097 个 f32**，严格单调递增（首 0.0 / 次 0.0244085044 / 末 1.5607948303），写命中 0；5 处读者全为 fld dword ptr [eax*4+0x8610b4]（0x4cadff / 0x4caea7 / 0x4cb399 / 0x4cb439 / 0x4cb49b，字节 d9 04 85 b4 10 86 00 完全一致）；闭式 atan(i·k) 取 k=0.0244133528486（由 k=tan(t[1]) 反解）时全表最大残差 **1.644e-06**（i=3720），而 f32 在该量级的量化步长远小于此（ulp≈2.2e-16），故不是纯 f32 量化误差；分四段各自反解 k 得 0.0244133528 / 0.0244127436 / 0.0244117571 / 0.0244105363，残差逐段降到 4.7e-07，说明更接近分段线性近似的倒数表而非单一闭式。(iii) 0x8650b8 之后是整数表（首 8：0x3cc7fe84 / 0 / 0x1ff / 0x3ff / 0x5ff / 0x7ff / 0x9ff / 0xbff，步长 0x200 等差）。

**负控.** N1 RTTI 解析器先跑正控 0x7ed500 失败，故不采信任何 RTTI 结论（避免单工具假 0）；N2 导入名解码器对非导入区 187 个 dword 得 0 可打印；N3 「同 RVA +0x40」负控 258 个里仍有 189 个可打印，说明该判据**偏松**，真正过硬的判据是「与 .detour 导入表名字逐项一致 258/258」；N4 descriptor 的 VA/RVA 两口径互斥（VA 读全乱码、RVA 读 16/16 全解）；N5 0x42c290 的读判据同时跑正控 0x4af540（6 条命中）与负控 0x401000（0 条）。

**自抓错 5 条.** ①m1 初版以 RTTI 为主判据，正控返回 None 时直接给出「全镜像 0 虚表」的错结论，根因是跨节 TypeDescriptor 被我的节归属检查误判；②m2 首版单遍 detail 扫描未加 -u，输出被 head 缓冲，两次误判挂死并 pkill，实际单遍 1 394 444 指令 140.9 s 可完成；③m13 首版把「操作数触碰槽格」一律当读，得 9012 条（把 4537 条构造写站点混入），且用未校验可达性的近邻起点，得「无函数读 ≥3 单元」；m15 改按 capstone access 位区分读写得 READ=6491/WRITE=2521；④m14 首版在读判据里同时用 access 与助记符白名单两套逻辑互相覆盖，输出停在首行，已弃用，改由 m15 单一路径；⑤m3 的回溯函数起点依赖「向后找 CC/90 填充」，在无填充的数字密集代码上挂住被 kill，该脚本结论作废、未进任何断言。

**未取得.** (a) .detour 是第三方追加（头部自带 0x108 字节内嵌 DOS 头与本节字段描述），但**是谁、在什么阶段追加**静态无法判定；(b) 0x80f0e0 的 DAT 表与 0x80f2f0 影子名字区按「dword 精确等于表首」判 0 引用，**未排除计算得到的访问**（[reg+disp]、push 立即数、memcpy 长度来源）；(c) IAT 是否被「先 load 后 call」当函数指针用（mov eax,[0x7e1xxx]; call eax）未做两指令窗口分类，仅测得 4798 条绝对引用（call 3458 / mov 960 / jmp 380，371 个格子全部被引用，无未引用格子）；(d) 252 单元业务语义仍未绑定。
"""

p = 'lead/next_re_20261117_r14/R14_COMMON.md'
old = open(p, 'rb').read()
assert hashlib.sha256(old).hexdigest() == '430d30a8bc27c567471b81623ef4225cc19031718456a9d6a5464661736e1a45', 'sha mismatch'
assert old.count(b'\r') == 1081, 'CR mismatch'
assert old.endswith(b'\n')
bak = 'R17_LEAD_BASELINE/R14_COMMON.md.before_r272_' + time.strftime('%Y%m%d_%H%M%S') + '.bak'
with open(bak, 'xb') as f:
    f.write(old)
new = old + b'\n' + SEC.lstrip('\n').encode('utf-8')
with open(p, 'wb') as f:
    f.write(new)
rb = open(p, 'rb').read()
print('BAK', bak)
print('CR', rb.count(b'\r'), 'LF', rb.count(b'\n'), 'bytes', len(rb))
assert rb.count(b'\r') == 1081, 'CR changed'
assert rb.startswith(old), 'prefix altered'
print('OK CR=1081')
