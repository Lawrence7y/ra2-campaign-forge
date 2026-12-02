# 卡 R276-A —— 单 COL 家族装表位移语义：135 组违例的成因分类（一次取证到位）

只读静态取证。项目根 /home/t628/projects/ra2-campaign-forge。目标 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4825360 字节）。
环境 python3 + capstone + pefile。禁 venv、禁 pip、禁改共享文件，写域仅 _r276/a_ 前缀。禁 git commit。
**最多 80 轮**。每个事实只允许一次脚本运行拿全（检索+统计+反控同一命令）。不要读主会话脚本，自己写。卡面与产物禁反引号。

## 段表口径（必须照此，否则读串段）
.text VA 0x401000 vsize 0x3df38d raw 0x1000；.rdata VA 0x7e1000 vsize 0x30074 raw 0x3e1000；.data VA 0x812000 vsize 0x367be4 raw 0x412000；.rsrc VA 0xb7a000 vsize 0x18128 raw 0x47e000；.detour VA 0xb93000 vsize 0x2718 raw 0x497000。
.data 的 vsize 远大于 raw 0x6c000，越过 raw 末端的 VA 不可读（必须按 raw 边界钳制）。

## 已确认的底层事实（直接引用，不要重复验证）
- 类型描述符 td 处 dword[td] == 0x7f9594，td+8 起是 ?.AVXxx@@ 名字。
- RTTI 完整类层次描述符 CHD 在 COL+0x10 指向处：dword[CHD+4] = attr(1 = CHD 签名标记 sm_ctor)，dword[CHD+8] = 基类数 n，dword[CHD+0xc] = 基类描述符数组指针。
- 基类描述符 BCD 20 字节：dword[0]=td，dword[4]=numContainedBases，dword[8]=mdisp，dword[0xc]=pdisp，dword[0x10]=vdisp。实测 AircraftClass CHD: n=18，bcd[0] mdisp=0 vdisp=0、bcd[4] (.?AUIRTTITypeInfo@@) mdisp=4。CCFileClass / INoticeSource / AbstractClass 的 mdisp/vdisp 全为 0 或 pdisp=0xffffffff。
- 装表形式：构造器里 mov dword ptr [基址+位移], 立即数_vtable地址；有的类先用 lea edi,[esi+4] 预偏置。
- 多 COL 家族域 254 组装表组全部满足「位移 + 基址预偏置 == COL 偏移字段(COL+4)」，违例 0。
- 单 COL 家族域同一判据：537 组里 402 组满足、135 组不满足。

## 本轮唯一要回答的问题
135 组违例的成因是什么。候选解释（不预设哪个对，全部要区分）：
- H1 同一模板类（如 DynamicVectorClass / VectorClass / TypeList / List）作为**成员内嵌**在多个宿主对象的不同偏移，这些站点的宿主对象不是该类的多态子对象，因此「位移 == COL 偏移字段」不适用。
- H2 违例站点在宿主函数内把 vtable 写进**栈上临时对象**（基址寄存器 esp 或来自 esp 的 ebp），spill 偏移与本类布局无关。
- H3 违例站点属于 **swap / 拷贝赋值辅助**：先暂存到临时对象再写回，位移与临时布局挂钩。
- H4 家族判定口径错误：家族按「类名」聚合，而同一名字下 88 条 vtable 的 col_va 是主视图 COL，偏移取自另一 COL，导致比较基准错位。检查该族的 COL 是否多于 1 个且 dword[vt-4] 与 col_va 不同。
- H5 其它（自己命名并描述）。

## 必须做的取证（一次命令内完成，别拆）
1. 用与主会话相同的口径重建 COL / vtable / 家族表，只保留单 COL 家族（家族 vtable 数 = 1 且该族只对应一个 COL）的装表组（组键 = 页号 0x400 对齐 + 基址寄存器 + 类名，组内站点数 >= 2），逐组计算 位移 + 基址预偏置 与 COL 偏移字段，列出全部不满足的组：组键、每个站点的地址 / 寄存器 / 原始位移 / 预偏置量 / 有效位移 / 该 vtable 的 dword[vt-4] 与 COL 偏移字段。
2. 对每个失败的站点判断基址寄存器来源：%esp 直接、%ebp（函数内 mov ebp,esp 之后的栈帧）、%eax/%ebx/%ecx/%edx/%esi/%edi（对象寄存器）。给每类计数。
3. 对每个失败站点，用 RTTI CHD 检验：该站点写入的 vtable 对应的 td 名字，是否作为**成员类型**出现在任何宿主类的 CHD 基类数组里（BCD td 名集合）。给命中数。这一步用来直接判 H1。
4. 同时给一个纯结构反控：随机取 135 个多 COL 家族的成功组，同样跑第 3 步，若成员类型命中率与之无差别，说明第 3 步不具判别力，必须如实写。
5. 给 2 个具体违例的字节级样例：站点前后各 8 条指令的反汇编原文（地址 助记符 操作数），让人能人工复核。

## 交付
_r276/a_singlecol.txt：节 A 口径与计数（COL/vtable/家族/单 COL 组总数，必须与 1216/1214/954 口径对齐）；节 B 135 组逐组表（可截断到前 60 组、但必须给全量计数）；节 C 按 H1..H5 分类的计数，必须严格加总等于违例组数；节 D 反控结果；节 E 两个字节级样例。
最后写一节「无法判定与仍缺证据」。

## 禁止
- 禁对整段 .text 开 detail=True 一次性 disasm（会 OOM）；全段线性扫描用 md.disasm_lite 或 <= 64KB 分块流式迭代，仅对命中地址单独开 detail。
- 禁把人给的上述数字直接当结论，必须自己算出来。
- 禁改任何非 _r276/a_ 前缀文件。
