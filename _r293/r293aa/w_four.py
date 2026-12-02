#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293AA 四件套追加：wx 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验。"""
import hashlib, os
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=f'{ROOT}/R17_LEAD_BASELINE'
FILES={
 'r14': (f'{ROOT}/lead/next_re_20261117_r14/R14_COMMON.md', 1081),
 'ledger': (f'{ROOT}/lead/GOAL_THREE_TARGETS_20261018.md', 337),
 'lock': (f'{ROOT}/lead/LEAD_LOCK', 137),
 'board': (f'{ROOT}/lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}
def sha(b): return hashlib.sha256(b).hexdigest()
old={}
for k,(p,ecr) in FILES.items():
    b=open(p,'rb').read()
    cr=b.count(b'\r')
    assert cr==ecr, f'{k} CR {cr} != {ecr}'
    old[k]=(sha(b),len(b),b.count(b'\n'),cr)
    bak=f'{BASE}/r293aa_{k}.bak'
    with open(bak,'xb') as f: f.write(b)
    print('BACKUP',bak,'sha',old[k][0][:8],'bytes',old[k][1],'lf',old[k][2])

r14 = """

## 2.401

R293AA: 全局 dim 0x89c2dc 写入来源闭合。全 TSV 写指令唯一 0x42ac60 a3dcc28900 mov [0x89c2dc],eax；函数入口 0x42ac00，eax 在 0x42ac52 由 [esp+0xc] 参数对象装入，dim=[obj+0xc]+[obj+8]+1，随后 imul eax,eax 得 dim 平方、lea edi,[eax*4] 得 4 倍。同函数 0x7c8e17 被直接调用 4 次（0x42ac70/79/82/8b，非卡面的 2 次；0x42ac75 是 push edi），返回 eax 分别存 esi+0x1c/0x18/0x24/0x20，四个同尺寸独立数组、无写循环无 rep stosd。排除 H1 硬编码常量与 H3 多处写，支持 H2 运行期对象字段（字段名须 win-main）。0x89c2dc 引用地面真值：写 1、mov 64（1 写+63 读）、imul 163、add 幻影 0；裸字节 dc c2 89 00 出现 227 次=227 条指令各 1 次、全在 .text、数据段 0。跨家族审计发现 insn.tsv 在 VA 0x5a0fff 解码失步（把一条 imul eax,[0x89c2dc] 错分为 0f/af scasd/05dcc28900 add 三行伪指令，TSV 共 138 行点开头伪指令），主会话逐命中归属解码 audit_recalc.py 12 PASS/0 FAIL 独立确认，取代 lead_recalc.py 依赖 TSV 的 read_imul_162 与 raw_in_operand_226 口径。R293Z 四处 80×dim² 与本处 4×dim² 属两套分配体系（第四处 0x585d32 补追溯 0x585d0c mov edi,[0x89c2dc]+0x585d16 imul edi,edi）。free 卡 1236 实跑 27 轮、1237 实跑 21 轮均无 OVERTIME；deepseek 审计 1238 实跑 24 轮 OVERTIME（13.33' vs 8.0'），6 CONFIRMED/2 PARTIAL；主会话 lead_recalc 19 PASS/0 FAIL、audit_recalc 12 PASS/0 FAIL。证据 _r293/r293aa/EVIDENCE_R293AA.md。
"""
ledger = """

## §1454（R293AA）

R293AA: dim 全局 0x89c2dc 写指令全表唯一 0x42ac60，dim=[obj+0xc]+[obj+8]+1 来自函数参数对象（入口 0x42ac00，eax 取 [esp+0xc]），排除硬编码与多处写、支持运行期字段（字段名须 win-main）。同函数 0x7c8e17 四处调用 0x42ac70/79/82/8b 返回存 esi+0x1c/0x18/0x24/0x20，四个 4×dim² 独立数组，与 R293Z 的 80×dim² 槽数组两套体系。引用地面真值 mov 64/imul 163/add 0，裸字节 227 次全在 .text。审计发现 insn.tsv 在 0x5a0fff 失步（imul 被错分三行伪指令，TSV 共 138 行点开头伪指令），主会话逐命中归属解码 12 PASS/0 FAIL 订正。free 卡 1236/1237 实跑 27/21 轮无 OVERTIME，审计 1238 实跑 24 轮 OVERTIME 6 CONFIRMED/2 PARTIAL，主会话复算 19+12 PASS/0 FAIL。证据 _r293/r293aa/EVIDENCE_R293AA.md。
"""
lock = """

**UU · R293AA 收口.** 静态本体：dim 全局 0x89c2dc 写指令唯一 0x42ac60 a3dcc28900，dim=[obj+0xc]+[obj+8]+1（函数 0x42ac00，eax 取 [esp+0xc]），H1 硬编码与 H3 多处写排除、支持 H2 运行期对象字段。同函数 0x7c8e17 四处调用 0x42ac70/79/82/8b 返回存 esi+0x1c/0x18/0x24/0x20，四个 4×dim² 独立数组；与 R293Z 80×dim² 槽数组两套体系。引用地面真值 mov 64/imul 163/add 0，裸字节 227 次全在 .text 数据段 0。审计发现 insn.tsv 在 0x5a0fff 解码失步（一条 imul 被错分三行伪指令，TSV 共 138 行点开头伪指令），主会话逐命中归属解码订正。free 卡 1236 实跑 27 轮、1237 实跑 21 轮无 OVERTIME；审计 1238 实跑 24 轮 OVERTIME 6 CONFIRMED/2 PARTIAL；主会话 lead_recalc 19+audit_recalc 12 项 PASS/0 FAIL。门禁现态复测 exit 1 唯一 FAIL C16b，unpinned 10 个 ids 391..398（上轮记 9 个已过期）。未取得：dim 运行期数值、[obj+8]/[obj+0xc] 字段名、四个 4×dim² 数组运行期内容须 win-main；C16b 重钉、F23/F35/F24/F29 次优先。证据 _r293/r293aa/EVIDENCE_R293AA.md。

UU short: R293AA dim global 0x89c2dc has a single write at 0x42ac60 with dim=[obj+0xc]+[obj+8]+1 from a runtime parameter object, four 0x7c8e17 calls allocate 4*dim^2 arrays stored to esi+0x1c/0x18/0x24/0x20; cross-family audit found insn.tsv desync at 0x5a0fff and lead recomputed ground truth imul 163 mov 64 add 0. Evidence _r293/r293aa/EVIDENCE_R293AA.md.
"""
board = """## R293AA (2026-12-03) · dim 全局 0x89c2dc 写入来源闭合 + insn.tsv 失步订正

- 静态本体主攻：写指令全表唯一 0x42ac60 a3dcc28900 mov [0x89c2dc],eax；函数入口 0x42ac00，eax 取 [esp+0xc]，dim=[obj+0xc]+[obj+8]+1；排除 H1 硬编码与 H3 多处写、支持 H2 运行期对象字段（字段名须 win-main）。同函数 0x7c8e17 四处调用 0x42ac70/79/82/8b（0x42ac75 是 push edi 非 call），返回存 esi+0x1c/0x18/0x24/0x20，四个 4×dim² 独立数组、无写循环；与 R293Z 80×dim² 槽数组两套体系。
- 引用地面真值：写 1、mov 64（1 写+63 读）、imul 163、add 幻影 0；裸字节 dc c2 89 00 出现 227 次=227 条指令各 1 次、全在 .text、数据段 0。审计发现 insn.tsv 在 VA 0x5a0fff 解码失步（一条 imul eax,[0x89c2dc] 错分为 0f/af scasd/05dcc28900 add 三行伪指令，TSV 共 138 行点开头伪指令），主会话逐命中归属解码 audit_recalc.py 12 PASS/0 FAIL 确认，取代 lead_recalc.py 依赖 TSV 的 162/226 口径。
- 门禁现态复测：exit 1 唯一 FAIL C16b，unpinned 10 个 ids 391..398（上轮记 9 个已过期）。
- 子代理：free 卡 1236 实跑 27 轮、1237 实跑 21 轮均无 OVERTIME；deepseek 审计 1238 申请 50 实跑 24 轮 OVERTIME 13.33' vs 8.0'，6 CONFIRMED/2 PARTIAL；主会话 lead_recalc 19 PASS/0 FAIL、audit_recalc 12 PASS/0 FAIL。
- 四件套：R14_COMMON 2.401、台账 §1454、LEAD_LOCK UU、看板 R293AA；CR 1081/337/137/0，看板 <=300 行，归档 CR 2952；wx 备份加 sha/CR 断言加回读全过，get_goal all_ok，无孤儿进程。
- 未取得：dim 运行期数值、[obj+8]/[obj+0xc] 字段名、四个 4×dim² 数组运行期内容须 win-main；C16b 重钉与六节号空缺口径、F23/F35/F24/F29 次优先，禁止预估回填。证据 _r293/r293aa/EVIDENCE_R293AA.md。

"""
adds={'r14':r14.encode(),'ledger':ledger.encode(),'lock':lock.encode(),'board':board.encode()}
for k,(p,ecr) in FILES.items():
    b=open(p,'rb').read()
    assert sha(b)==old[k][0], f'{k} changed after backup'
    nb=b+adds[k]
    with open(p,'wb') as f: f.write(nb)
    rb=open(p,'rb').read()
    assert rb==nb
    assert rb.count(b'\r')==ecr, f'{k} CR drift {rb.count(b"\r")} != {ecr}'
    assert sha(rb[:len(b)])==old[k][0]
    print('WRITE',k,'bytes',len(b),'->',len(rb),'CR',rb.count(b'\r'),'LF',rb.count(b'\n'))
