# R293V 静态本体取证（主会话复算 + 跨家族审计待补）

轮次：R293（任务族 R293V）。日期：2026-12-02。纯静态，t628 本机，未启动 gamemd.exe。

EXE sha256：73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
指令 TSV：_r281_lead/insn.tsv，1392706 行，地址升序。PE .text 基 0x401000，映像基 0x400000。
RTTI 来源：out/reverse/symbols.json classes 映射。

## 一 · 两问两判据

问一：全局 [0xabed10] 与 [0x89c2dc] 在 0x59e2ea 网格读取中的静态语义。候选 A：[0xabed10] 是 0x50 字节记录数组基址，元素布局即记录类型；候选 B：[0xabed10] 是被重建的一维扁平缓冲区拥有指针，[0x89c2dc] 仅为元素数与分配尺寸的维度。区分观察：找到写 [0xabed10] 的分配与 0x50 步进循环，比对分配尺寸是 dim²×4 还是 dim²×0x50；并检查 [0xabed10] 置零前是否被传入释放器。

问二：0x5f1960 的 [esi+0x38] 拥有者类属。候选 A：六个直接调用者属 ConvertClass/LightConvertClass 析构路径，+0x38 由构造器播种为 ConvertClass 成员；候选 B：调用者属网络/串口类，仅共享拥有指针习惯，无静态播种。区分观察：逐调用点回溯宿主函数边界、宿主 this-vptr 的 RTTI 类、宿主内 +0x38 写入与首 80 条 E8 调用目标的 +0x38 vtable 播种。

## 二 · 问一：全局语义与分配链

1. 引用普查（TSV 全量）：0xabed10 被引用 284 次，0x89c2dc 226 次，0xaa0e18 12 次。主会话复算全部命中。

2. 拥有指针证据：[0xabed10] 至少有 8 处读取后传入 0x7c8b3d 释放：0x578ff2/0x57a2f7/0x58590a/0x585ec1/0x59595a/0x5993c8/0x59954b/0x59a2f2。以 0x585904 为例：0x585904 a110edab00 = mov eax,[0xabed10]；0x585909 50 = push eax；0x58590a e82e322400 = call 0x7c8b3d；0x585912 892d10edab00 = mov [0xabed10],ebp（清零）。这是典型的分配-持有-释放-置空所有权链，排除标量解释。

3. 重建循环（sibling 簇，含 0x58bdc0 构造调用与 0x50 步进）：
   - 0x578ea7 e8142f0100 = call 0x58bdc0；0x578eac 83c750 = add edi,0x50；0x578eaf 4e = dec esi；0x578eb2 892d10edab00 = mov [0xabed10],ebp；0x578eba c70510edab0000000000 = mov [0xabed10],0。
   - 0x57a109 e8b21c0100 = call 0x58bdc0；0x57a10e 83c750 = add edi,0x50；0x57a114 891d10edab00 = mov [0xabed10],ebx；0x57a11c 置零。
   - 0x5856ff e8bc660000 = call 0x58bdc0；0x585704 83c350 = add ebx,0x50；0x58570a 892d10edab00 = mov [0xabed10],ebp；0x585712 置零。
   - 0x585d4e e86d600000 = call 0x58bdc0；0x585d53 83c650 = add esi,0x50；0x585d5d 891d10edab00 = mov [0xabed10],ebx。

4. 分配尺寸链：0x578e7b 8b35dcc28900 = mov esi,[0x89c2dc]；0x578e81 0faff6 = imul esi,esi（dim²）；0x578e84 8d04b6 = lea eax,[esi+esi*4]（×5）；0x578e87 c1e004 = shl eax,4（×16）；0x578e8a 50 = push eax；0x578e8b e887ff2400 = call 0x7c8e17。即 dim²×0x50 字节的一维扁平缓冲区。0x58bdc0 每槽初始化 0x4c 字节并把 +0x4a 置 1（执行卡 A 证据）。对照 0x42ac60 a3dcc28900 = mov [0x89c2dc],eax；0x42ac65 0fafc0 = imul eax,eax；0x42ac68 8d3c8500000000 = lea edi,[eax*4]；0x42ac70 e8a2e13900 = call 0x7c8e17，是独立的 dim²×4 分配路径，目标同为 0x7c8e17 但不是 [0xabed10] 的重建路径。

5. 网格读取：0x59e2c2 8b1510edab00 = mov edx,[0xabed10]；0x59e2d5 0faf0ddcc28900 = imul ecx,[0x89c2dc]；0x59e2e2 8d0c89 = lea ecx,[ecx+ecx*4]；0x59e2e5 c1e104 = shl ecx,4；0x59e2ea 8b4c1138 = mov ecx,[ecx+edx+0x38]。索引式为 (coord_y×dim + coord_x)×0x50 + 0x38，与重建分配尺寸吻合。

结论问一：[0xabed10] 定为拥有指针，指向按 dim²×0x50 重建的一维扁平缓冲；[0x89c2dc] 是维度，用于元素数与两种分配尺寸。候选 B 成立，候选 A 的“记录数组基址”语义未被证明；0x38 只是 0x50 字节槽内偏移，具名字段类型静态不可判。

## 三 · 问二：0x5f1960 调用者宿主

1. 六个 E8 直接调用者（全语料唯一）：0x5f0227 e834170000、0x5f1673 e8e8020000、0x5f16b0 e8ab020000、0x5f1bab e8b0fdffff、0x5f3673 e8e8e2ffff、0x5f36b0 e8abe2ffff。主会话与 Card B 逐字节一致。

2. 宿主函数边界（以真实 prologue 为准，非 ret+1 的失步段）：0x5f0227 宿主 0x5f0185..0x5f03a9（0x5f0170..0x5f0184 为 TSV 失步段 inc edx/add [edi],ebx/xor al,1，不是真实指令流）；0x5f1673/0x5f16b0 宿主 0x5f1650..0x5f16d7；0x5f1bab 宿主 0x5f1b70..0x5f1bb1；0x5f3673/0x5f36b0 宿主 0x5f3650..0x5f36ea。

3. 宿主 this-vptr：0x5f1657 c706dcef7e00 = mov [esi],0x7eefdc（NullModemClass）；0x5f16cf c706d4c17e00 = mov [esi],0x7ec1d4（ConnManClass）；0x5f3657/0x5f36d3 同型。RTTI 映射：NullModemClass vtable_va 007EEFDC，ConnManClass vtable_va 007EC1D4。无 ConvertClass/LightConvertClass/VectorClass vptr。

4. 宿主内 +0x38 写入数：六个宿主全部为 0。首 80 条 E8 调用目标（含 0x7c8b3d 析构器、0x774950 全局实例访问、0x5bbed0 等）均未向 [ecx/eax+0x38] 写 vtable，也无 0x7c8e17 分配器调用。NullModemClass 构造器 0x5f15c0：0x5f15ca 33c9 = xor ecx,ecx；0x5f15f1 c700dcef7e00 = mov [eax],0x7eefdc；0x5f15fa 894838 = mov [eax+0x38],ecx（清零），非对象播种。

5. 与 R293F 的 VectorClass RTTI 宿主 {0x4f7139,0x6af359,0x6af433,0x6b6f92,0x7b1aa9,0x7b2779} 完全不相交。

结论问二：候选 A 排除，候选 B 成立。0x5f1960 的拥有者可静态命名为 NullModemClass/ConnManClass（按宿主），不是 ConvertClass 析构路径；但 +0x38 被指对象类仍静态不可判——指针在运行期赋值（很可能来自全局 0xa8ea70，位于未初始化 .data，文件内无静态 vptr）。

## 四 · 正反控与复算

- 正控：892d10edab00、c70510edab0000000000、a3dcc28900、0fafc0、8d3c8500000000、0faf0ddcc28900、8b4c1138、8b4e38、897e38、c706dcef7e00、c706d4c17e00 全部 TSV/PE 双验一致。
- 负控：0x578eac add edi,0x50 不触全局；0x5f1966 的 8b4e38 是标量式寄存器源 +0x38 读，非 0x59e2ea 网格站点；0x4717f6 立即数 0xa 非 vtable；0x5f1973 寄存器源 edi 写 +0x38。
- 主会话独立复算 _r293/r293v/lead_recalc.py：37 PASS / 0 FAIL，含sha256、TSV 行数、PE 段基、18 处字节锚点、调用目标解析、全局引用普查、释放链、六调用者、RTTI 映射、宿主类归属与不相交性。
- 入口口径订正：主会话初版以 ret+1 得 0x5f1645/0x5f1b64/0x5f3645/0x5f0170，落在 0x90 nop 或失步段；Card B 用 0x5f1650/0x5f1b70/0x5f3650/0x5f0185 为真实 prologue。已按 Card B 口径修订复算，结论不变。
- 子代理：task 1213 Card A（hy4flash-free/exec，申请 80，实跑 16 轮，6.32 分钟，无 OVERTIME）交付 cardA.py/cardA.txt/summary.json，32 项 PASS、744 条引用指令 TSV/PE 双验；task 1214 Card B（hy4flash-free/exec，申请 80，实跑 35 轮，5.37 分钟，无 OVERTIME）交付 cardB.py/cardB.txt/summary.json/run.log，16 PASS/0 FAIL。
- 审计：task 1215 deepseek/audit，申请 50 轮，结论见文末补录。
- 仍缺证据：网格槽具名字段类型、+0x38 被指对象动态类型、0xa8ea70 运行期值、间接调用落点须 win-main 动态取证，本轮不断言。

## 五 · 跨家族审计补录（task 1215）

审计：task 1215 deepseek/audit，申请 50 轮，实跑 37 轮，10.82 分钟，[OVERTIME 10.82′ vs 8.0′ 预算]，如实记录。产物 _r293/r293v/audit/audit.py（522 行）/audit.txt（604 行）/summary.json（431 行）。78 项检查 PASS / 0 FAIL，按规则 D 由主会话独立复算后采信。

判定：A1/A2/A3/B1/B2/B3 六项 CONFIRMED，B4 PARTIAL。主会话复算逐项成立。关键订正两点：

1. 入口口径：0x5f0227 宿主真实入口是 0x5f0180（a14cb5a800 = mov eax,[0xa8b54c]，后接 0x5f0185 sub esp,0xa0），不是主会话初版的 0x5f0170（那是 0x5f012d jmp dword ptr [ecx*4+0x5f0170] 引用的四字 switch 跳转表数据：0x5f0142/0x5f0142/0x5f0134/0x5f0154），也不是 Card B 的 0x5f0185（晚一条指令）。0x5f1650/0x5f1b70/0x5f3650 则正确（0x5f1645/0x5f1b64/0x5f3645 是 11-12 字节纯 nop 填充）。争议间隙内无 vptr 装点、无 +0x38 写，类归属结论不变。
2. 统计口径：全局引用审计给出 0x89c2dc=227 而主会话给 226，差异来自审计把 0x5a1001 mov eax,0x89c2dc（立即数，非方括号访存）计入；本证据正文采用主会话的严格方括号访存口径 226，两个口径并存并说明。Card B 把六个调用点地址与四个函数起始地址比对属类别错配，恰好结论仍成立。symbols.json 无裸 VectorClass 键（非真空类），B2 的 Vector 措辞仅由「无 Vector 命名装点」支撑。
3. A3 精度订正：四处 0x58bdc0 调用 rel32 字节互不相同（e8142f0100/e8b21c0100/e8bc660000/e86d600000），必须解位移而不能比字节；0x585d4e 是调用，0x585d53 是增量 add esi,0x50，Card A 把 0x585d53 称为调用点是笔误，循环形态与步长结论不变。
