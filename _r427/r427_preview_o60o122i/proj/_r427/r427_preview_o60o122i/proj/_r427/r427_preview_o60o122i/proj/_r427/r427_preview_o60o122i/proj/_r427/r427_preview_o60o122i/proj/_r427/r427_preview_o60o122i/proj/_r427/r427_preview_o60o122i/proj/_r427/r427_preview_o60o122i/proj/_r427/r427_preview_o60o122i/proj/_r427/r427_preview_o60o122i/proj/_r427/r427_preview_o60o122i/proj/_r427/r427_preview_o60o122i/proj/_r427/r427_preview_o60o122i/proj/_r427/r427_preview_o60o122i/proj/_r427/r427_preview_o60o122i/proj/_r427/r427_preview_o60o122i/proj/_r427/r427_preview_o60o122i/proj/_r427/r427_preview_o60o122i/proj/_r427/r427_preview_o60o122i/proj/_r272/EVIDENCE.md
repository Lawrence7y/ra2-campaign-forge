# R272 证据台账 · gamemd.exe 导入表定性 + R271 三处结论的撤回

样本 ra2bench/gamemd.exe，4825360 字节，md5 4f37486e5b0dbe2ae5f45aeee0f98367，
sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。

## 本轮待回答的问题

R271 把 .rdata 的 0x7e10d0..0x7e1354（161 dword）与 0x80f2f0..0x80f574（161 dword）
判为「C++ 虚表/静态方法表块」。本轮问题：这两块到底是什么？
可区分观察：若是虚表，则应存在 MSVC RTTI（vtable-4 指向 CompleteObjectLocator），
且消费方式应是 `mov reg,[obj]; call [reg+k*4]`；若是导入地址表，则应有
IMAGE_IMPORT_DESCRIPTOR 指向它，且格子内是 IMAGE_IMPORT_BY_NAME 的 RVA。

## 主结果 1：本镜像确实有完整导入表，且它指向这两块

m1：全 .rdata 按 dword 扫，能解析出 MSVC RTTI（COL sig=0 → TypeDescriptor ".?AV"）的
虚表起点 **0** 个（本镜像 .rdata 0x7e1000..0x812000 无 RTTI）。正控失败提示我 RTTI
解析器本身走不通（vtable-4 在 0x7ed4fc 确为 COL 0x805640，但 TypeDescriptor 名区在
.data 0x82ab00，属另一处布局），故改用行为证据。

m2/m3/m4/m6：DataDirectory[1]（Import）RVA=0x7955c0 → VA 0xb955c0，落在追加的
**.detour 节**（VA 0xb93000，VirtualSize 0x2718，RawSize 0x3000，raw 0x497000）。
该表 16 条 IMAGE_IMPORT_DESCRIPTOR，**Name/FirstThunk/OriginalFirstThunk 字段是 RVA**
（+0x400000 才能解出 dll 名；直接当 VA 读会得到乱码 —— 这是 R271 未识别该表的直接原因）。

16 个 FirstThunk：0x7e1000 / 0x7e1028 / 0x7e1048 / 0x7e1050 / 0x7e1058 / 0x7e10b4 /
0x7e10d0 / 0x7e135c / 0x7e138c / 0x7e1394 / 0x7e1518 / 0x7e1528 / 0x7e1540 / 0x7e1590 /
0x7e15c8 / 0xb93758。其中 0x7e10d0 = **KERNEL32.dll 的 IAT，162 个 thunk**；
0x7e1394 = **USER32.dll 的 IAT，96 个 thunk**。

DataDirectory[12]（IAT）RVA=0x3e1000 size=0x608 → VA 0x7e1000..0x7e1608，正好覆盖
上述 15 个 .rdata FirstThunk。independent 佐证：.detour 头 dword[8]=0x3e1000、
dword[9]=0x608，与 DataDirectory[12] 逐位相同；dword[4]=0x40f0e0（文件偏移，对应
VA 0x80f0e0）、dword[5]=0x140=320=16×20（一份 16 条 descriptor 表的字节数）、
dword[10]=0x793000（.detour 自身 RVA）、dword[11]=0x108（内嵌 DOS 头 e_lfanew）。

## 主结果 2：这 258 个格子里的值不是代码地址，是 hint/name 的 RVA

m10 决定性测试。若格子里是代码地址，则值 + ImageBase 应指向 .text 里的函数；
若格子里是 IMAGE_IMPORT_BY_NAME 的 RVA，则值 + ImageBase 应指向
`u16 hint` + `asciiz name` 结构。

实测：258 个格子（KERNEL32 162 + USER32 96）全部 +0x400000 落在 .rdata
0x80f828..0x811064 的导入名字区，**258/258 解得可打印 ASCII 名**，且与 .detour
导入表同一 index 的 OFT 所给名字 **258/258 完全一致**（mismatch 0）。

前三个：0x7e10d0 = 0x0040fbb6 → hint 707 "VirtualProtect"；0x7e10d4 = 0x0040fbe8 →
hint 349 "GetSystemTime"；0x7e10d8 = 0x0040fbf8 → hint 397 "GlobalMemoryStatus"。
末个：0x7e1354 = 0x00411044 → hint 303 "GetNumberOfConsoleInputEvents"。

独立口径（m11）：把四个区（0x7e10d0 162、0x7e1394 96、0x80f2f0 162、0x80f5b4 96）
共 516 个 dword 逐个按 RVA→hint/name 解码，**516/516 可打印**，首末名分别是
VirtualProtect / GetNumberOfConsoleInputEvents 与 DefWindowProcA / RegisterHotKey。
负控：同一解码器对 .rdata 非导入区 0x7e1610（7 dword）、0x7e5b70（180 dword）
解得 **0/187 可打印**。

## 主结果 3：0x80f2f0 一片是 .rdata 导入区的影子副本，且无人引用

m6：0x80f2f0 起与 0x7e10d0 起偏移 0x2e220 处**逐字节相同**（KERNEL32 162 dword、
USER32 96 dword、整段 0x5c8 字节三口径全 True）。.data 里另有一份 16 条 descriptor
表在 **0x80f0e0**（下称 DAT 表），它的 OriginalFirstThunk 指向 0x80f2f0 这批影子名字，
但 FirstThunk 仍指回 0x7e1xxx 的原 IAT；DAT 表按 dll 名排序，.detour 的 DET 表按
first-thunk 排序，两者不是同一张表的两份拷贝。

全映像按 dword 精确搜 0x80f0e0 / 0x80f2f0 / 0x80f220：**各 0 引用**。
（该判据只覆盖「精确等于表首」的 dword，见未取得项 (c)。）

## 主结果 4：R271 三处结论必须撤回

**撤回 A.** R271 主结果 D 写「0x7e10d0..0x7e1354（162 指针含 5）、0x7e1394..0x7e1510
（96 含 2）、0x80f2f0..0x80f574、0x80f5b4..0x80f730 为典型 C++ 虚表/静态方法表块」。
实测这四块是**导入名（hint/name）区与其影子副本**，不是虚表，也不是任何表的方法指针。

**撤回 B（同源）. R271 主结果 F 的「单函数读 ≥3 单元者仅 1 个（0x42c290，3 单元 6 槽）」。**
m12（主会话独立复算）：0x42c290..0x42c8ed 共 508 条指令，绝对数据操作数 6 个、去重 5 个
（0x7e1748 / 0x7e2800 / 0x7e3810 / 0x7e3818 / 0x87f858），**命中的单元槽 0 个**；
寄存器携带的槽地址 0 个；`[reg+disp]` 解析到槽 0 个。正控 0x4af540 同判据得 6 条读
（0x8a0790/0x8a0794/0x8a0798 各 2 次），负控 0x401000 起 0x400 字节得 0 条。
真正的槽读命中在 [0x42c000,0x42e000) 只有 8 条，全在 **0x42d214 起的另一个函数**里，
读的是 0x89c278（单元 375 pos10）与 0x89c27a（pos11），单一单元。

**未撤回、保留.** R271 主结果 D 里「表外 24 处 dword 指向 17 个构造项」的计数本身成立
（m11 复现得 total hits=24、distinct items=17）；但其中 **14 处（7 个构造项）落在上述
四个导入名区**，必须剔除；余下 **10 处（10 个不同构造项）** 不受影响：
0x50c7e4（.text，项 2728）、0x80f0e0、0x80f11c、0x80f1a8（.rdata）、0x86e1cc、
0x870dbc、0x871450、0x871fc4、0x872da4（.data）、0xb7b5c8（.rsrc）。

## 主结果 5：7 处「IAT 格值恰好等于构造项地址」是密度巧合，不是语义重合

m16：258 个格值落在 [0x40f828,0x411064] 共 1552 个对齐 dword，该窗口内有 44 个构造
项（密度 0.028/dword），随机期望 258×0.028 = **7.31**，实测 **7**。若格值本应是
散在整段 .text（0.0039/dword），期望只有 1.00。两种读法的判别点不在计数而在可解释性：
RVA 读法**强制** 258/258 都能解出 hint/name，代码地址读法对此没有任何机制。

## 负控与自抓错

负控：N1 RTTI 解析器先跑正控（0x7ed500 已知虚表）失败，故本轮不用 RTTI 结论；
N2 导入名解码器对非导入区 187 个 dword 得 0 可打印（m11）；
N3 「+0x40 偏移」负控 258 个里仍有 189 个可打印 —— 说明名字区密度高，此判据**偏松**，
真正过硬的是「与 .detour 导入表名字逐项一致 258/258」；
N4 descriptor 表 RVA/VA 口径互斥：按 VA 读得乱码 dll 名，按 RVA 读 16/16 全解出，
口径唯一。

自抓错：
① m1 初版把 RTTI 解析当作主判据，正控（0x7ed500）返回 None 直接给出「全镜像 0 虚表」的
错结论；根因是 TypeDescriptor 名区在 .data、COL 的 ptd 字段在 .rdata，我的 secof 检查把
跨节当失败。改为行为证据后一切自洽。
② m2 首版单遍 detail 扫描 + 三块判据一起跑，140.9 s 且输出被 head 截断前无缓冲，
误以为挂死两次（两次 pkill），实际是 -u 未开 + 缓冲。m2 最终以 -u 跑通 1 394 444 指令。
③ m13 首版把「操作数触碰槽格」一律当读，得到 9012 条（把 4537 条构造写站点混进来），
且用未校验可达性的近邻函数起点，得「无函数读 ≥3 单元」。m15 改按 capstone access 位
区分读/写并先排除构造体，重算（见下）。
④ m3 的回溯函数起点用「向后找 CC/90 填充」，在整段无填充的数字密集代码上会挂住；
该脚本被 kill，结论作废，未进入任何断言。

## 未取得

(a) .detour 节是第三方追加的（头部自带一份 0x108 字节内嵌 DOS 头与该节的 5 个字段描述），
但**是谁、在什么阶段追加的**，静态无法判定；只能证明本文件里 DataDirectory[1] 指向它。
(b) 0x80f0e0 的 DAT 表按「第一层 dword 精确等于表首」判据 0 引用，但**未排除计算得到的
访问**（[reg+disp]、push 立即数、memcpy 长度来源等），故只能说「无静态精确引用」。
(c) 0x7e1000..0x7e1608 这段 IAT 是否被当作「函数指针表」直接 call（即 `call [0x7e1xxx]`
之外的 `mov eax,[0x7e1xxx]; call eax`）—— m2 已测得 1327 条 MEM-ABS 引用，其中 call 形式
占多数，但没有做「先 load 后 call」的两指令窗口分类，此线未闭合。
(d) 252 单元的业务语义仍未绑定；R272-A 给出 83/252 覆盖与 3 个簇（父函数 0x6dd8b0 /
0x51b350 / 0x73d450），未经跨家族审计前不作结论。

## 补测（本轮收口前加测，关闭未取得 (c)）

m18/m19：IAT 格子是否被「先 load 后 call」当函数指针用。判据：`mov reg,[cell]` 与随后
（同一基本块内、无分支、≤2 条指令）`call/jmp reg` 成对出现。全 .text 1 394 444 条指令：
直接形 `call/jmp [cell]` **3838** 处；两指令形 `mov reg,[cell] / call reg` **79** 处
（样例 call@0x4077b2 / mov@0x4077aa / esi / cell 0x7e11f0；call@0x4c8509 /
mov@0x4c8501 / edi / cell 0x7e13dc 等）。负控：同一检测器换上非 IAT 格子
0x7e1610..0x7e162c 得 direct 0 / pairs 0；换上构造表头 0x812000..0x812040 得 0 / 0。
⇒ IAT 同时被两种形态消费，**不存在**「IAT 全被改写成转发/包装函数指针」的迹象；
R271 的「四块虚表」判定没有第二种解释空间。
