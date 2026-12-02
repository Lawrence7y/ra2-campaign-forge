# R254-E1 — 独立取证：1214 张 vtable 与 954 个 RTTI 类名的不一致面（槽域分割 + 终止词 + 重复表语义）

## 环境与硬约束
- 目录 /home/t628/projects/ra2-campaign-forge，目标 ra2bench/gamemd.exe（PE32，4825360 B）。
  段表请自己用 pefile 读，不要硬编码。参考：.text VA 0x401000，.rdata VA 0x7e1000，.data VA 0x812000。
- 只读；产物只写 _r254_r17/e1/。python3 + pefile + capstone。
- 防 OOM：禁止 md.detail=True、禁止对整段 .text 一次性 md.disasm()；只用 md.disasm_lite() 且单次切片 <=64 字节。
- 全部检查写进一个脚本，一条命令跑完，最后按要求打印 SUMMARY。命令带 timeout。

## 背景（不要照抄，自己独立算）
MSVC vtable 在 .rdata 的布局：某处一个 dword 是 COL 指针，紧接其后就是 slot0..slotN-1。
RTTI COL 结构（COLocator）在 .rdata，其 +4 是 signature(0)、+8 是 offset、+0xC 是 TypeDescriptor 指针、+0x10 是 ClassHierarchyDescriptor 指针。
**注意：TypeDescriptor 结构体在 .data 段（不在 .rdata）**，名字在 TD+8 的 C 字符串，形如 .?AVFoo@@。
上一轮有人把 TD 的段限定 .rdata，导致 1214 张表全解析失败——你不要重复这个错误。
ClassHierarchyDescriptor：+8 = numBaseClasses，+0xC = 指针数组地址；该数组每项是 BaseClassDescriptor 指针（不是内联结构），
BaseClassDescriptor 布局：+0 = TypeDescriptor 指针、+4 = numContainedBases、+8/+0xC/+0x10 = PMD(mdisp,pdisp,vdisp)、+0x14 = attributes、+0x18 = CHD 指针。

## 必须产出的 6 项
S1 用「.rdata 里每个 dword 若指向一个合法 COL（COL+4==0 且 COL+0xC 指向 .data/.rdata 且该 TD 名字以 .?A 开头）则记该 dword 位置 p」的办法，
   枚举所有 COL 指针位置；把 p+4 且 slot0 落在 .text 的位置记为 vtable 起点 V。
   报告：COL 指针位置数、V 的个数、以及 V 集合与下列 1214 个地址集合是否逐元素相等（给出对称差个数）：
   集合从文件 _r253_r17/m/extent.json 的 lawA 键取（hex 字符串）。
S2 对每个 V，槽数 = 从 V 起连续为 .text 段内地址的 dword 个数（不设窗口上限）。报告：
   (a) 槽数总和；(b) 最大值及其 V；(c) 槽数=0 的表个数；
   (d) 所有「槽域 dword 位置」（V+4*i）总个数，以及其中被两张表重复占用的位置个数（应为 0，若不为 0 逐个列出）。
S3 终止词分类：对每个 V，取 V+4*slots[V] 处的 dword t。报告：
   (a) t==0 的个数；
   (b) t 恰等于某个 COL 指针位置的 dword 值（即下一个表的 COL 地址）的个数；
   (c) t 落在 .text / .rdata / .data 各多少个；
   (d) t 的数值去重后有几种。
   另报：(e) 对每个 V，从「槽域结束位置」到「.rdata 里下一个 COL 指针位置」的字节距离，给出距离分布（距离=0 有多少个）。
S4 RTTI 名字：对每个 V，取 COL=V-4，TD=dw(COL+0xC)，名字=cstr(TD+8)。报告：
   (a) 能解析出以 .?A 开头名字的 V 个数（应 1214）；
   (b) 不同名字个数（应 954）；
   (c) 出现次数 >=2 的名字有多少个、各自出现几次（只列前 10 个按次数降序）。
S5 重复表语义（本卡重点）：对 S4(c) 里每个出现 >=2 次的名字，取出它对应的那几个 V，逐组报告：
   (a) 该组的槽数是否全部相等；
   (b) 该组的 slot 值列表是否完全相同（同长度且同位置同值）；
   (c) 若不同，给出两两之间的相同位置个数与不同位置个数；
   (d) 该组的 numBaseClasses（CHD+8）是否相等。
   然后统计：(e) 有 N>=2 个表的名字中，槽列表完全相同的组有多少、部分相同的有多少、完全不同的有多少。
S6 共享槽值：统计所有 14044 个槽值（V+4*i 的 dword）的去重个数，以及出现次数 >=2 的槽值个数。
   对出现次数最多的 5 个槽值，给出该地址前 12 条指令（disasm_lite）与它被多少张表使用。

## 控制项
C1 正控：随机取 5 个 V，打印它的 COL、COL 四个字段、TD 地址与段名、类名字符串、槽数、slot0 的 4 字节原始 hex。
C2 负控：随机取 200 个 .rdata 位置（不是 COL 指针位置），按 S1 的合法 COL 判据判定，报告误判为正的个数。
C3 一致性：S2(a) 槽数总和 必须等于 S2(d) 的槽域位置总个数（两张表不得重叠）；给出两个数。
C4 负控：把所有 V 的槽数统一 +1 后，S3(b)（终止词是下一个 COL）的计数必须显著下降；给出原值与 +1 后的值。

## 输出
最后打印 SUMMARY，S1..S6 与 C1..C4 每条一行，全部带数字。不要写散文，不要写建议。
