#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293CK/CL 四件套追加：wx 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验。"""
import hashlib, os, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
BASE = ROOT + '/R17_LEAD_BASELINE'
FILES = {
    'r14': (ROOT + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    'ledger': (ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'lock': (ROOT + '/lead/LEAD_LOCK', 137),
    'board': (ROOT + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


old = {}
stamp = str(int(time.time()))
for k, (p, ecr) in FILES.items():
    b = open(p, 'rb').read()
    cr = b.count(b'\r')
    assert cr == ecr, '%s CR %d != %d' % (k, cr, ecr)
    assert b'2.431' not in b if k == 'r14' else True
    old[k] = (sha(b), len(b), b.count(b'\n'), cr)
    bak = '%s/r293ck_%s_%s.bak' % (BASE, k, stamp)
    with open(bak, 'xb') as fh:
        fh.write(b)
    print('BACKUP', bak, 'sha', old[k][0][:8], 'bytes', old[k][1])

r14 = '''

## 2.431 · R293CK/CL 容器 vptr 写站点触发链与 slot2 双实现裁决

- Q1 H1（静态候选）：对 0xabfda0 的 29 条引用分为立即写 9（0x7eed20 八处、0x7eed40 一处）、edi 寄存器写 8、地址装入 10、真读 2；8 条 reg 写源值由 0x5d5f3d/0x5d79f5/0x5d7a20/0x5d7e58 装 0x7eed20，故 0x7eed20 语义写共 16 处。八个立即写点中，0x5d604d（0x5d609b call）与 0x5d6181（0x5d61cf call）所在函数体直接调用 0x5d89f0，后者在另一 ret 路径 0x5d8a25 call 0x7c8e17，构成容量分配触发候选；其余六处仅见 0x7c978a。对照站点 0x5d5b28（写 0x7eed40）直接调用 0x7c8b3d。订正卡 A 对 0x5d89f0 首 ret 截断（实为 27 条两 ret 0x5d8a1e/0x5d8a37）与 0x7c93e8 首 ret 截断（实为 29 条两 ret、含 0x7c9428 间接释放）。
- Q2 H1：0x5d8730（vtable 0x7eed20 slot2）与 0x5d8590（vtable 0x7eed40 slot2）为实质不同实现。两者均 73 条、共享前 21 条归一化指令，首分歧 0x5d873c je 对 0x5d859c jne；派生版两 ret、字段集含 +0x10，基类版三 ret、字段集缺 +0x10/+0x14；直接 call 站点分别 0x5d8752/0x5d8799 与 0x5d85b6/0x5d8606，间接 [edx+0xc] 分别 0x5d87be/0x5d8632。+0x10 写 0x5d87cb 前的 0x5d87c9 jge 只是越界钳制，H2 单实现优化差异排除。symbols.json 与 PE 字节确认 0x7eed20=?$DynamicVectorClass@PAVMultiplayerGameMode@@（COL 0x806f28）、0x7eed40=?$VectorClass@PAVMultiplayerGameMode@@（COL 0x806f58）；两函数直接 E8/E9 入边 raw 与 TSV 双法均 0，正控 0x5d86d0 一 caller 0x5d7d08。
- 子代理：free 1353 卡 A 6 轮/4.08 分 H1，free 1354 卡 B 31 轮/5.42 分 H1（曾 OOM kill 137 后改流式成功），audit 1355 deepseek 10 轮/11.08 分 OVERTIME 且 4000 字截断；规则 D 主会话 lead_recalc 8/8 PASS、ruleD_final 8/8 PASS（审计 REFUTED 全复算采纳）。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。证据 _r293/r293ck/EVIDENCE_R293CK.md。
'''

ledger = '''

## §1484 · R293CK/CL 立即 vptr 写点触发链与 slot2 双实现

0xabfda0 引用 29 = 立即写 9（0x7eed20 八、0x7eed40 一）+ reg 写 8 + 地址装入 10 + 真读 2；8 条 reg 写源均 0x7eed20，故 0x7eed20 语义写 16。八立即写点中 0x5d604d/0x5d6181 经 0x5d609b/0x5d61cf call 0x5d89f0 到 0x5d8a25 call 0x7c8e17，判容量分配静态触发候选；订正 0x5d89f0（27 条两 ret）与 0x7c93e8（29 条两 ret）首 ret 截断。slot2 两实现 0x5d8730/0x5d8590 各 73 条、首 21 归一化指令同、首分歧 je/jne，派生版两 ret 含 +0x10、基类版三 ret 缺 +0x10/+0x14，PE 与 symbols 证实 vtable 0x7eed20/0x7eed40 分属 DynamicVector/Vector；直接入边 0，H2 排除。free 1353 6 轮、1354 31 轮、audit 1355 10 轮 OVERTIME 截断；规则 D 8+8 PASS。证据 _r293/r293ck/EVIDENCE_R293CK.md。
'''

lock = '''

**CK · R293CK/CL 收口.** 静态本体两问：Q1 H1——0xabfda0 的 29 引用分为立即写 9（7eed20 八/7eed40 一）、reg 写 8、地址装 10、真读 2；8 条 reg 写源均 0x7eed20 使语义写 16。八立即写点中 0x5d604d/0x5d6181 经 0x5d609b/0x5d61cf call 0x5d89f0 到 0x5d8a25 call 0x7c8e17，为容量分配静态触发候选；订正 0x5d89f0 与 0x7c93e8 首 ret 截断。Q2 H1——slot2 0x5d8730/0x5d8590 各 73 条、共享前 21 归一化指令、首分歧 je/jne，派生版两 ret 含 +0x10、基类版三 ret 缺 +0x10/+0x14，属两独立实现，PE 与 symbols 证实 0x7eed20/0x7eed40 分属 DynamicVector/Vector，直接入边 0。free 1353 6 轮、1354 31 轮无 OVERTIME（1354 曾 OOM kill 137 后改流式），audit 1355 10 轮 OVERTIME 且输出 4000 字截断；规则 D 主会话 8+8 PASS。运行期触发路径/间接落点留 win-main，F23/F35 禁止预估。证据 _r293/r293ck/EVIDENCE_R293CK.md。
'''

board = '''## R293CK/CL (2026-12-03) · 容器 vptr 写点触发链与 slot2 双实现

- Q1 H1：0xabfda0 引用 29 = 立即写 9（7eed20 八/7eed40 一）+ reg 写 8（源均 7eed20，语义写 16）+ 地址装 10 + 真读 2。八立即写点中 0x5d604d/0x5d6181 经 0x5d89f0（0x5d609b/0x5d61cf）到 0x5d8a25 call 0x7c8e17，判静态容量分配候选；订正 0x5d89f0 与 0x7c93e8 首 ret 截断。
- Q2 H1：0x5d8730/0x5d8590 各 73 条、首 21 归一化指令同、首分歧 je/jne，派生版两 ret 含 +0x10、基类版三 ret 缺 +0x10/+0x14，属两独立实现；PE 与 symbols 证实 0x7eed20/0x7eed40 分属 DynamicVector/Vector，直接入边 0，H2 排除。
- free 1353 6 轮、1354 31 轮（曾 OOM 137 改流式）、audit 1355 10 轮 OVERTIME 输出 4000 字截断；规则 D 主会话 8+8 PASS，无 OVERTIME 误采信。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。
- 证据：_r293/r293ck/EVIDENCE_R293CK.md。

'''

adds = {'r14': r14.encode(), 'ledger': ledger.encode(), 'lock': lock.encode(), 'board': board.encode()}
for k, (p, ecr) in FILES.items():
    b = open(p, 'rb').read()
    assert sha(b) == old[k][0], '%s changed after backup' % k
    nb = b + adds[k]
    with open(p, 'wb') as fh:
        fh.write(nb)
    rb = open(p, 'rb').read()
    assert rb == nb
    assert rb[:len(b)] == b
    assert sha(rb[:len(b)]) == old[k][0]
    assert rb.count(b'\r') == ecr, '%s CR drift %d != %d' % (k, rb.count(b'\r'), ecr)
    if k == 'board':
        lines = rb.count(b'\n')
        assert lines <= 300, 'board lines %d > 300' % lines
        print('WRITE', k, 'bytes', len(b), '->', len(rb), 'CR', rb.count(b'\r'), 'LINES', lines)
    else:
        print('WRITE', k, 'bytes', len(b), '->', len(rb), 'CR', rb.count(b'\r'), 'LF', rb.count(b'\n'))
