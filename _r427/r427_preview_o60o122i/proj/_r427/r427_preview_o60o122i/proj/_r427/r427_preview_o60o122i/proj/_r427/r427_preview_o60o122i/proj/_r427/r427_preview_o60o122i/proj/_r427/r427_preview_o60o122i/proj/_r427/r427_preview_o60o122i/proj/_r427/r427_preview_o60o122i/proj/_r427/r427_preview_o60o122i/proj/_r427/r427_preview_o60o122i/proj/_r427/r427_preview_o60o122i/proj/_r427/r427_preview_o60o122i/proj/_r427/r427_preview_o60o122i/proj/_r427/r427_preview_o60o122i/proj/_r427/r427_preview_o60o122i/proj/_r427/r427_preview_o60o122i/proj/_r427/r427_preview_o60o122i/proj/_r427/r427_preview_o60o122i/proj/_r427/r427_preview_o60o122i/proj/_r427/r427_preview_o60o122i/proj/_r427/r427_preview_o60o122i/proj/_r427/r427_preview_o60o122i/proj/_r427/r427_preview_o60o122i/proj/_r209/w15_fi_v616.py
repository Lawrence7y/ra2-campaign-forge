# -*- coding: utf-8 -*-
"""FACT_INDEX V616：对 F01 追加 ⑮ 段（本轮三项订正 + 新事实），不动 evidence 列（避 D7）。"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
D=ROOT+'/lead/next_re_20261117_r14'
SRC=D+'/R17_R131_FACTINDEX_V615/FACT_INDEX.tsv'
VDIR=D+'/R17_R131_FACTINDEX_V616'; NEW=VDIR+'/FACT_INDEX.tsv'
os.makedirs(VDIR,exist_ok=True); assert not os.path.exists(NEW)
db=open(SRC,'rb').read(); ls=db[:-1].split(b'\n')
assert len(ls)==57 and ls[1].startswith(b'F01\t'), len(ls)
f=ls[1].split(b'\t'); assert len(f)==5
old=f[1].decode('utf-8')
ADD=('；⑮**R209 第十一段交付（三项订正 + 六条新事实；主会话 _r209/m69 61 断言 + m70 45 + m71 27 = 133 断言 / 35 反控 / 0 FAIL；'
 '跨家族审计 #647（deepseek，29 回合 / 5.40 分 / 无 OVERTIME）TRUE 6 / PARTIAL 1 / FALSE 0 / CANNOT 0，其 A6 口径问题由主会话 n19_tl14.py 独立复算并采纳；'
 '执行员 #646（hy4，19 回合 / 3.50 分 / 无 OVERTIME）succeeded）**：'
 '**🔴 订正一（推翻上一段结论）**：409 张容器表（VectorClass 200 / DynamicVectorClass 195 / TypeList 14）的 slot0 地址**两两互不相同**——distinct_slot0 = 409、共用 slot0 分组数 0、分组内表数 0（反控 distinct != 385、不存在任何 count>=2 的 slot0）；主会话与审计 #647 两条独立实现同值。'
 '⇒ 上一段 ⑭(f) 的「409 表只对应 385 个不同 slot0 ⇒ 24 张表共用 slot0 ⇒ 家族成员数由元素析构平凡性决定」**作废**：385 与 24 分别是「slot0 落入 73 B 同构族的表数」与「不落入的表数」，被错记成「不同 slot0 数」。'
 '**24 张族外表结构** = 10 组 VC/DVC 同元素类型配对（20 张）+ 4 张 DynamicVectorClass<HashObject<...>> 单侧（0x7ed520/0x7ed540/0x7ef770/0x7f042c）；抹 >=5 位立即数后 **9/10 组 slot0 逐条相同**，唯一例外 USubzoneTrackingStruct（VC 0x58a470 58 条/144 B、DVC 0x58a5b0 45 条/120 B）；24 个 slot0 的形状分布 (26,74)x8 /(29,84)x8 /(42,101)x4 /(43,111)x2 /(45,120)x1 /(58,144)x1。'
 '**🔴 订正二（七槽条数与跨度为线性截断值）**：以「入口线性反汇编到首个 ret」度量基准表 0x7eac28 得 24/26/28/18/7/5/4 条、跨度 73/54/69/39/14/12/13 B；改用 **CFG 覆盖**（越界前向跳转目标继续展开）后为 **24/31/73/18/23/10/4 条、跨度 73/62/174/39/51/27/13 B**；截断槽恰为 **slot1 / slot2 / slot4 / slot5**（反控：slot0 / slot3 / slot6 两口径相等）。'
 '⇒ ⑭(c) 中 slot1「26 条/54 B」、slot2「28 条/69 B」、slot4「7 条/14 B」、slot5「5 条/12 B」四条订正为 **31/62、73/174、23/51、10/27**。'
 '**slot4 真语义 = find / indexOf**：0x512d60 真体 23 条/51 B/2x ret 4，门 byte[+0xc] 为 0 则 xor eax,eax 早退，非零则按 [+8] Count 在 [+4] Items 线性查 *arg，命中返回下标、未命中 or eax,0xffffffff 返回 -1。'
 '**🔴 订正三（口径）**：0x512bd0 / 0x512fa0 / 0x513370 的「42 条 / 108 B」是 **CFG 口径**，线性为 36 条 / 90 B，须双标；三体抹立即数后逐条完全相同（两两差异 0）。'
 '**新事实（+0x10 = Capacity 的类归属）**：VectorClass 0x7eac28 七槽对 +0x10 **零访问**；DynamicVectorClass 0x7eac88 与 TypeList 0x7eac08 在 slot2 收敛（mov eax,[esi+8]; mov ecx,[esi+0x10]; cmp; jge; mov [esi+0x10],eax）、slot3 清 0（mov [esi+0x10],0）、slot4 读取；构造器 VC 版 0x5138f0 写集 {+4,+8,+0xc,+0xd} 且 ret 8，DVC 版 0x513190 另写 +0x14=0xa 与 +0x10=0、ret 8 ⇒ **+0x10 Capacity / +0x14 GrowthStep 仅 DynamicVectorClass 层存在**，+4 Items / +8 Count / +0xc IsInitialized / +0xd IsAllocated 三层共有（与 0x8b4120 的字段语义第 2 次独立复现一致）。'
 '**新事实（三模板槽址共享拓扑）**：409 表 x 7 槽逐槽 distinct 地址 = 409/200/396/396/396/396/200；VC↔DVC 195 对中仅 slot1 与 slot6 同址；DVC↔TL 13 对中 **slot1..slot6 六槽全同址、slot0 异址**；VC↔TL 14 对中仅 slot1 与 slot6 同址 ⇒ slot1（+8 Count 逐元素相等比较）与 slot6（operator[]：[ecx+4] + [eax+ecx*4]，**零边界检查**）三层共用，**slot2/3/4 由 DVC 与 TL 共享同一份代码、VC 另有独立实现**。'
 '**新事实（14 组 TL/VC 同元素类型配对差异，钉死审计 A6）**：归一化 = 抹 >=5 位立即数 + 位置对齐差；**13/14 组** pos = [0,0,47,14,23,0,0]、LCS 编辑距 = [0,0,22,1,10,0,0]；**唯一例外 VRGBClass**（TL 0x7e4e58 / VC 0x7e4e38）pos = [0,0,53,14,35,0,0]（该对 slot1 46 条、slot2 105 条、slot6 14 条 ret 8）⇒ 结论须收窄为「除 RgbClass 外的 13 组」，差异恒只在 slot2/3/4，TypeList 侧多出 +0x10 维护。'
 '**新事实（0x67b8xx 三装载器，结案上一段未取得项①）**：0x67bb10 / 0x67b8f0 / 0x67b720 三者 **CFG 148 条 / 464 B / 2x ret 0xc**（线性 99 条 / 318 B），体同构，各绑定一条独立流水线——解析器 0x524cb0 / 0x41cef0 / 0x7480d0；VC 构造器 0x5138f0 / 0x513990 / 0x513940；赋值算子 0x512bd0 / 0x513370 / 0x512fa0；slot1 表项 [0x7eac34]→0x512d30、[0x7eac74]→0x5134d0、[0x7eac54]→0x513100（均为 VC 表 +0xc 即 slot3）；直接 call 站点 **6 / 1 / 1**（0x66fa31/0x670648/0x6706b0/0x670718/0x670780/0x6707e8 → 0x67bb10；0x66f9e4 → 0x67b8f0；0x66fa60 → 0x67b720，调用者全在 0x66f7xx..0x670xxx）⇒ Aircraft / Infantry / Unit 三族的「INI 键名 → 类型指针 → 写回容器」装载器。'
 '**新事实（三宿主身份 + .data 入口序列）**：三宿主**不在** 1216 个 .?AV 槽中的任何一个，且 0x67bb10 / 0x67b8f0 在 .text 里的 imm32 引用数 0；**0x67b720 是 .data 串 0x86e0d8..0x874cdc（6914 项 / 27656 B）的 index 4200（表项 0x872278）**——该串严格单调递增、步长 515..683、首 0x4012a9、尾 0x7e0e1b、每项都指向 .text、串两侧紧邻值 0x00400fff / 0x007e101f 均非 .text（边界反控）、串内不含任何 House 容器算子（0x512bd0/0x512fa0/0x513370/0x511850/0x5116a0/0x5138f0/0x513190/0x512dc0 逐个反控为 false）⇒ 它是 **.data 里的函数入口序列表**，不是跳转表。'
 '**自错 4 条 0 进结论**：E1（QZP6 共用 slot0 → 实 409 全互异）；E2（七槽 4 条截断值）；E3（赋值算子未标口径）；E4（本轮初稿误判三宿主共调 0x512fa0，实测各调自己的赋值算子，已改为 V5.each_calls_own_assign + neg_assign_not_shared 反控）。'
 '**未取得**：0x86e0d8 序列的生成者与消费者；.data 是否还有其它同类等步长入口序列；三装载器调用者 0x66f7xx..0x670xxx 段的类归属与 +0xcc8/+0xd1c/+0x1194/+0xbe4 四偏移归属；USubzoneTrackingStruct 的 VC/DVC slot0 为何不同构（58 vs 45 条）。')
f[1]=(old+ADD).encode('utf-8')
row=b'\t'.join(f); assert row.count(b'\t')==4
ls[1]=row
new=b'\n'.join(ls)+b'\n'; assert b'\r' not in new
with open(NEW,'xb') as fh: fh.write(new)
rb=open(NEW,'rb').read()
print('V615 %d -> V616 %d bytes, rows %d, CR %d'%(len(db),len(rb),rb.count(b'\n'),rb.count(b'\r')))
print('SHA',hashlib.sha256(rb).hexdigest())
