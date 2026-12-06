# -*- coding: utf-8 -*-
import hashlib, os, time
ROOT = '/home/t628/projects/ra2-campaign-forge'
BASE = ROOT + '/lead/next_re_20261117_r14/R17_LEAD_BASELINE'
FILES = {
    'r14': (ROOT + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    'ledger': (ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'lock': (ROOT + '/lead/LEAD_LOCK', 137),
    'board': (ROOT + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}
TAG = 'R296AC_' + time.strftime('%Y%m%dT%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()
old = {}
for k, (path, ecr) in FILES.items():
    b = open(path, 'rb').read()
    cr = b.count(b'\r')
    assert cr == ecr, (k, cr, ecr)
    old[k] = (sha(b), len(b), b.count(b'\n'))
    bak = BASE + '/' + os.path.basename(path) + '.' + TAG + '.bak'
    with open(bak, 'xb') as f: f.write(b)
    assert sha(open(bak, 'rb').read()) == old[k][0]
    print('BACKUP', os.path.basename(bak), 'sha', old[k][0][:12], 'bytes', old[k][1], 'lf', old[k][2])

r14 = """

## 2.499 R296AC static main attack: third-vtable slot0 shape and vptr installation census
Q1: does the DynamicVectorClass char pointer vtable 0x7e5bc4 slot0 0x49ee10 have the same constructor shape as Blitter 0x499cc0 and RLEBlitter 0x499da0? No. The ret-bounded body is 0x49ee06..0x49ee56 with 34 rows; 0x49ee10 is the function entry push esi, the only c706 store is c706245c7e00 storing 0x7e5c24 into dword ptr [esi] at 0x49ee16, and the body calls shared helper 0x7c8b3d twice at 0x49ee28 and 0x49ee4b. The two control families remain c706-interior entries storing their own heads. Whole-TSV direct e8 calls to all three slot0 entries and fake controls are zero, so all three are dispatch-only in the decoded corpus, H2. Q2: are the three heads installed as bulk-copy templates? No. Exact-token census is 58 for 0x7e5b88, 52 for 0x7e5ba0 and 13 for 0x7e5bc4, all immediate-to-memory stores with zero source-operand reads; 1482 rep movsd rows examined with zero predecessor windows containing any head. All head installation is per-object single-slot writes, H1. Free executor 1625 hy4flash-free 19 turns 305 s no OVERTIME, executor 1626 hy4flash-free 22 turns 327 s no OVERTIME, both 80 requested; auditor 1627 deepseek 20 turns 260 s no OVERTIME, P1 to P10 all PASS. Lead rule-D recomputation 25 of 25 PASS. Gate rc=1 with C16 hollowed sections 348 and 350 and C16b unpinned 83, up from 82; no gate or FACT_INDEX edits, no gamemd launch, no whole-text detail disassembly, no orphans. Evidence _r296ac/EVIDENCE_R296AC.md.
"""
ledger = """

## §1549 R296AC static main attack: third slot0 constructor and single-slot vptr writes
The 0x7e5bc4 DynamicVectorClass char pointer vtable slot0 0x49ee10 is a function entry push esi inside a 34-row body 0x49ee06..0x49ee56 whose only c706 store writes 0x7e5c24, not 0x7e5bc4, and whose two calls both target 0x7c8b3d; this differs from the 0x499cc0 and 0x499da0 c706-interior entries. Direct e8 calls to all three slot0 entries are zero. Exact-token census gives 58, 52 and 13 head references, all immediate-to-memory stores, zero source reads, and zero head tokens in any of 1482 rep movsd predecessor windows, so there is no bulk vtable template copy in the decoded corpus. Evidence _r296ac/EVIDENCE_R296AC.md.
"""
lock = """

**CCCC · R296AC 收口.** 静态本体：第三虚表 0x7e5bc4 的 slot0 0x49ee10 是 0x49ee06 至 0x49ee56 的 34 行函数入口 push esi，体内唯一 c706 写 0x7e5c24 而非 0x7e5bc4，两次调用共享 helper 0x7c8b3d；前两族仍为 c706 内部入口，三个 slot0 入口零直接 e8 调用，H2。三虚表头 58、52、13 处引用全为立即数写槽，零源读；1482 条 rep movsd 逐窗核验零表头命中，仅逐对象单槽安装，无模板拷贝，H1。free #1625 19 轮、#1626 22 轮无 OVERTIME，audit #1627 20 轮 P1 至 P10 全 PASS 无 OVERTIME，规则 D 25/25 PASS。门禁 C16/C16b FAIL，C16b unpinned 83。无动态、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r296ac/EVIDENCE_R296AC.md。
"""
board = """## 第 296 轮 R296AC 静态本体收口
第三虚表 0x7e5bc4 的 slot0 0x49ee10 是函数入口而非 c706 内部入口，34 行体内写 0x7e5c24、两次调用共享 helper 0x7c8b3d；三个 slot0 入口零直接 e8 调用。三虚表头 58/52/13 处引用全为逐对象写槽，1482 条 rep movsd 零命中，无模板拷贝。free #1625 19 轮、#1626 22 轮、audit #1627 20 轮均无 OVERTIME，审计 P1 至 P10 全 PASS，规则 D 25/25 PASS。门禁 C16/C16b FAIL、C16b unpinned 83，未改门禁/FACT_INDEX，无动态、无整段 detail、无孤儿。证据 _r296ac/EVIDENCE_R296AC.md。

"""

adds = {'r14': r14.encode('utf-8'), 'ledger': ledger.encode('utf-8'), 'lock': lock.encode('utf-8')}
for k in ('r14', 'ledger', 'lock'):
    path, ecr = FILES[k]
    nb = open(path, 'rb').read() + adds[k]
    assert nb.count(b'\r') == ecr, (k, nb.count(b'\r'), ecr)
    with open(path, 'wb') as f: f.write(nb)
    rb = open(path, 'rb').read()
    assert rb == nb and sha(rb[:old[k][1]]) == old[k][0]
    print('WRITE', k, 'bytes', old[k][1], '->', len(rb), 'CR', rb.count(b'\r'), 'LF', rb.count(b'\n'))
path = FILES['board'][0]
nb = open(path, 'rb').read() + board.encode('utf-8')
assert nb.count(b'\r') == 0 and nb.count(b'\n') <= 300, nb.count(b'\n')
with open(path, 'wb') as f: f.write(nb)
rb = open(path, 'rb').read()
assert rb == nb and sha(rb[:old['board'][1]]) == old['board'][0]
print('WRITE board bytes', old['board'][1], '->', len(rb), 'CR', rb.count(b'\r'), 'LF', rb.count(b'\n'))
print('DONE')
