# R322 静态本体证据：0x140 对象身份与 12 字节记录结构

## 待回答问题与区分判据

Q1（卡 A）：例程 0x595ce0 在 0x595cf4 写入 0x7ed94c 并通过 0x7c8e17 分配 0x140 字节；它是否是 RTTI 类名 DynamicVectorClass<WIN32_FIND_DATAA*> 的对象构造/初始化体。H1 要求：0x7ed94c 派生 vptr 存储存在，0x5ad9f0 基类构造写 0x7ed92c，symbols.json 唯一映射两张表，且唯一直接调用者 0x596274 位于操作全局实例指针 0xabe154、0xabe150 的例程内。H2 要求上述任一链缺失。

Q2（卡 B）：全局 0x87cb98、0x87cb9c、0x87cba4 是否描述固定 10 项、每项 12 字节的记录表，且 0x7d4b92、0x7d5a2e 是两个首 dword 键查找助手。H1 要求：两个助手都有 count*3*4 与 +0xc 步长，分别比较 [edx+4] 与 [edx]，磁盘值为 3、7、0x78、10，且三全局零写入。H2 要求 12 字节步长或键比较不成立。

Q3（主会独立补强）：0x596274 所在例程是否提供可观察的游戏操作语义。判据是 IAT 导入解析、常量字符串解码和调用点上下文，不声称任何运行期目录内容或结果。

## 语料与目标完整性

- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，4,825,360 字节。
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1,392,706 条物理行。
- out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688，988 个类。
- ImageBase 0x400000；.text VA 0x401000、virtual size 0x3df38d、raw pointer 0x1000；所有 PE 读取均为有界节区映射读取。

## Q1：结论 H1

- 0x595ce0 首个 ret 严格体为 [0x595ce0,0x595fa7)，245 条指令，712 字节，最后一条为 c3 ret。关键行：0x595cef e8fc7c0100 call 0x5ad9f0；0x595cf4 c74424184cd97e00 mov dword ptr [esp+0x18], 0x7ed94c；0x595cfc c744242c0a000000 mov dword ptr [esp+0x2c], 0xa；0x595d04/0x595d78/0x595ddb 三处 6840010000 push 0x140，分别后接 0x7c8e17 直接调用。
- 0x5ad9f0 严格体为 [0x5ad9f0,0x5ada1e)，18 条指令，c7062cd97e00 在 0x5ada08 将基类 vptr 0x7ed92c 写入 [esi]；体内没有对 0x7c8e17 的直接调用。0x595ce0 严格体内对 HeapAlloc IAT 0x7e1278 的调用为 0。
- 全 TSV 中 0x7ed94c 精确 token 命中 1 条，0x7ed92c 命中 4 条；伪地址 0x7ed94d、0x7ed92d 均 0。0x595ce0 的直接 E8/E9 入边仅 1 条，来自 0x596274；0x5ad9f0 的直接入边仅 1 条，来自 0x595cef；0x7c8e17 有 2832 条直接调用。
- symbols.json 中 0x007ED94C 唯一映射到 ?$DynamicVectorClass@PAU_WIN32_FIND_DATAA@@，基类为 ?$VectorClass@PAU_WIN32_FIND_DATAA@@；0x007ED92C 唯一映射到 ?$VectorClass@PAU_WIN32_FIND_DATAA@@。二者各有 7 个 vfunc，前两个 vfunc 分别为 0x5ad480/0x5ad430，且 0x5ada08 正落在 base vptr 写入路径上。
- 结论：0x595ce0 是 DerivedVector 的构造/初始化体，先调用 0x5ad9f0 建立 VectorClass 基类，再把 0x7ed94c 派生 vptr 写入本对象栈槽，随后按 0x140 字节分配。卡 A 的 160 行上限导致其 strict-body 报为 cap_hit，主会完整 245 行复算已纠正该展示边界，判词不变。

## Q2：结论 H1

- 0x87cb98=3、0x87cb9c=7、0x87cba0=0x78=120、0x87cba4=10；120 除以 10 等于 12。0x87cb98、0x87cb9c、0x87cba4 的全 TSV 精确 token 命中共 11 条，全部是 mov 读取，0 条写入；伪邻位 0x87cb99、0x87cb9d、0x87cba5 均 0。
- 助手 0x7d4b92 严格体 25 条指令，止于 0x7d4bce 的 c3 ret。关键算术：0x7d4ba9 lea edi,[ecx+ecx*2]；0x7d4bac lea edi,[edx+edi*4]；0x7d4baf add eax,0xc；遍历比较 0x7d4bb6/0x7d4bc5 cmp dword ptr [eax+4], esi；首项比较 0x7d4ba1 cmp dword ptr [edx+4], esi。直接调用者为 0x7d48bd 和 0x7d4a7b，共 2 条。
- 助手 0x7d5a2e 严格体 25 条指令，止于 0x7d5a67 的 c3 ret。关键算术：0x7d5a44 lea edi,[ecx+ecx*2]；0x7d5a4a add eax,0xc；0x7d5a55/0x7d5a58 再一次 count*3 与 base+count*4；遍历比较 0x7d5a51/0x7d5a5f cmp dword ptr [eax], esi；首项比较 0x7d5a3d cmp dword ptr [edx], esi。直接调用者仅 0x7d5903，共 1 条。
- 0x7d48de 处的 8b0da4cb8700 mov ecx,[0x87cba4] 位于写入 [eax+8] 之后；紧随其后的 0x7d48ea/0x7d48ed/0x7d48f0 使用相同的 12 字节步长和 +0xc 游标，因此该写入体也是同一记录表的消费者。
- 988 个符号类的 vtable、COL 和 type descriptor 中没有一个等于 3、7、120 或 10，排除了把这些 dword 作为 RTTI 地址的解释。

## Q3：0x596274 所在例程的可观察操作语义

- 0x596274 所在首个 ret 严格体为 [0x595fb0,0x5962ff)，231 条指令。调用点 0x596274 e867faffff call 0x595ce0 前有 FindFirstFileA/CreateDirectoryA/CopyFileA 等 IAT 调用或直接调用。
- PE 导入表解析：0x7e1208 是 KERNEL32.FindFirstFileA，0x7e1108 是 KERNEL32.CreateDirectoryA，0x7e1104 是 KERNEL32.CopyFileA。
- 有界 PE 字符串读取：0x82bb0c 为 rmcache\\*.mmp，0x829abc 为 RandMap.img，0x82bb24 为 RandomMap。结合 0x595d1c 的 push 0x82bb0c，可静态判定该调用链参与随机地图图片缓存目录扫描与 RandomMap 资源初始化。此结论不推断运行期文件是否存在。

## 子代理与主会复算

- 免费执行卡 1922（R322A_OBJECTID，magpie-anthropic/work/cn:hy4flash-free，申请 80 轮）：实际 63 轮，13.5 分钟，wait 按 2 分钟预算标记 OVERTIME。交付 _r322/cardA/evidence.py、result.txt、SUMMARY_A.md，判词 H1；其展示边界采用 160 行 cap，主会按 245 行完整 strict body 复算。
- 免费执行卡 1923（R322B_RECORDSTRUCT，同模型，申请 80 轮）：实际 16 轮，4.45 分钟，wait 按 2 分钟预算标记 OVERTIME。交付 _r322/cardB/evidence.py、result.txt、SUMMARY_B.md，判词 H1。
- 免费审计卡 1924（R322_AUDIT，同模型，申请 80 轮）：实际 14 轮，4.43 分钟，无 OVERTIME。报告写在 lead/next_re_20261117_r14/_r322/audit/audit_report.txt，因为审计器把相对路径解析到 r14 工作目录；文件为 LF、零 CR、零反引号。审计独立给出 POS-A1/A2/A3 与 NEG-A1/A2/A3 全 True、VERDICT-A=H1，POS-B1/B2/B3 与 NEG-B1/B2/B3 全 True、VERDICT-B=H1；主会未直接采信，已用独立脚本复算 32 项全 PASS。审计还自订正调用体起点为 0x595fb0（主会起点 0x595fa8 仅是紧邻 ret 后的 nop，不影响 IAT、字符串或调用点结论）与 TSV 四列 schema。
- 主会规则 D：_r322/lead/final_recompute.py 单遍读取 1,392,706 行，并对 PE 和 symbols.json 做有界读取，输出 ruleD_final.json；32 项检查 PASS，0 FAIL。覆盖三份语料哈希、TSV 行数、两条完整 strict body、两张 vptr 的类映射、唯一调用者、2832 个 0x7c8e17 入边、导入解析、三个字符串、两个助手体、11 条全局读取和五组伪地址控制。
- 全程未启动 gamemd.exe，未对整段 .text 开启 detail 反汇编，未做动态取证，未改门禁或 FACT_INDEX，收口时无孤儿取证进程。

## 复算命令

python3 /home/t628/projects/ra2-campaign-forge/_r322/lead/final_recompute.py
