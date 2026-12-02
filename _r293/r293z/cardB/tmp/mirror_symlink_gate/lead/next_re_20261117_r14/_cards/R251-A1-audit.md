# R251-A1 跨家族只读审计：327 个零安装覆盖类的二分是否成立

角色 audit，只读。不得修改任何既有文件。可写你的中间产物到 /home/t628/projects/ra2-campaign-forge/_r251_r17/a1/（目录自建）。

## 被审对象
主会话 R251 声称了下面一组结论。你的任务是**逐条找出它们哪里错、哪里是重言、哪里功效不足**，而不是附和。所有你要反驳的点，必须给出可复算的判据与你自己算出的数。

## 待审结论（原文）
T1 全段 .text 反汇编 1150117 条指令；立即数为 vtable 且写单基址内存的存点 4277 条 = 对象寄存器 3216 + 栈寄存器 1061。
T2 对象寄存器 3216 条中写位移 D 等于该 vtable 自己的 claim mdisp 的有 3009 条 = 93.56%。
T3 只算对象寄存器且 D==claim，覆盖位置 850/1214 = 70.02%；按类聚合 = 623 全有 / 327 全无 / 4 部分。
T4 上述 327 个全无类二分：171 个类的全部 vtable 地址在 .text 任何指令操作数中出现 0 次；156 个至少出现过一次但从未以 claim 位移被写。
T5 间接通道已封：对 204 个从未作立即数出现的 vtable 地址，追其值在 PE 里的所有落点（holding location），检查 .text 是否有指令读该落点地址（绝对地址内存操作数），结果 0/204 可达；作为正控，1010 个"出现过"的地址里有 10 个可达，而 200 个随机 .rdata dword 的基率是 0/200。
T6 覆盖与 vtable 槽数（长度）强相关：meanlen(full) - meanlen(none) = 8.031，而把 (covered,total) 在类间置换 200 次的分布是 [-6.347, +5.240]，观测值落在包络之外。
T7 vtable 槽数取自 CL[td] 的第 3 元素 runlen（_r237_r17/m/m3_layout.py:94），1214 个 vtable 全部取到，分布 55 个不同值、最大 344、均值 11.57。

## 背景工具（可复用）
    import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r244_r17/m')
    from m1_common import *
给 VTS（COL 地址 -> [vtable va]）、COLS（COL -> td/mdisp/name/chd/num/bca）、CL（td -> [(mdisp, ifc, runlen, va)]）、P、nm、rd32、pick、bcds、NOFIT。
claim 映射：claim[va] = (COLS[c]['td'], COLS[c]['mdisp']) 对所有 c 与其 VTS[c] 里的 va。
中间结果 JSON 在 /home/t628/projects/ra2-campaign-forge/_r251_r17/m/（sweep/roles/decomp/rawmat/reach/vlen2/stack/never/unused）。你可以读它们，但**结论必须自己从 PE 或这些原始数据复算**，不得只读 JSON 里的汇总字段。

## 请重点攻的方向（至少完成前四项）
Q1 T4 的 171 与 156 是否真的互斥且穷尽 327？我的 156 里有多少其实是"出现过、但出现在一个完全无关的用途"（例如 cmp 立即数、call 绝对地址），把那类再剔除后 156 会变成多少？
Q2 T5 的间接通道封堵是否严密？我只检查了"绝对地址内存操作数"。请指出我漏掉的寻址形式（例如 [reg+disp] 表基址、mov reg,[reg] 两级加载、lea 取地址后间接读），并量化这些形式在 .text 里对这些落点的覆盖面。若你发现缺口，请给出缺口规模。
Q3 T2 的 93.56% 是否只是 D==0 的零基线伪影？1214 个位置里有 954 个 claim mdisp 是 0（78.6%），而对象寄存器存点里 D=0 有 2187 条。请只在 D!=0 的子集上重算命中率，并与你构造的零控比较，给出诚实的功效判断。
Q4 T6 的相关性是否是长度差异的必然结果（例如 dtor/多态类天然槽数多且必然被构造，而 171 全是某类单态工具类）？请用另一个不依赖长度的分层（例如按名字前缀、按 BCA 记录数）检验该结论是否只是"类重要性"的代理，并给出你认为该结论该被降级到什么措辞。
Q5 我这轮有几个已被我自己判为作废的方法（m10 的"读位移 K>=长度即活"用了 maxK=12021344，是绝对地址误判成位移；m11 用 len(vs) 当长度；m12 用 len(VTS[c]) 恒为 1）。请检验 m14_concl.py 是否还残留同类错误，特别是 P12 的"p~1e-9"这个措辞是否站得住。

## 纪律
- 一条命令跑完一组取证，禁止逐条单点命令。所有命令带 timeout。
- 防 OOM：禁止对整段 .text 开 detail=True 或一次性 md.disasm，必须 disasm_lite 64KB 分块。
- 你的每一条结论都要标 CONFIRMED / PARTIAL / REFUTED，并给出你算出的数字。
- 最后一段写"若只能保留一条修正意见，是哪一条"。
