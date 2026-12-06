#!/usr/bin/env python3
import os
import hashlib
import time

ROOT = '/home/t628/projects/ra2-campaign-forge'
STAMP = time.strftime('%Y%m%dT%H%M%S')
FILES = {
    'COMMON': (ROOT + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    'LEDGER': (ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'LOCK': (ROOT + '/lead/LEAD_LOCK', 137),
    'BOARD': (ROOT + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def read_assert(path, exp_cr):
    b = open(path, 'rb').read()
    cr = b.count(b'\r')
    assert cr == exp_cr, (path, cr, exp_cr)
    return b

def wx_backup(tag, path, b):
    p = ROOT + '/R17_LEAD_BASELINE/20261205T' + STAMP + '_R349_' + tag + '_wx.bak'
    assert not os.path.exists(p), p
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(b)
    return p, sha(b)

COMMON_APPEND = '''

## 2.636
- R349 Card A H1 qualified: the 0x18-byte producer path resolves statically. 0x7c9430..0x7c9441 has 6 rows, 0x7c9442..0x7c946d has 16 rows and 0x7c946e..0x7c94bb has 30 rows. The only IAT call in this chain is 0x7c94b3 HeapAlloc slot 0x7e1278, KERNEL32.dll hint 409. The contiguous cdecl pushes before the call are exactly three: 0x7c94ad handle [0xb78b9c], 0x7c94ab flags 0 and 0x7c94aa size esi; 0x7c94a4 add esi,0xf and 0x7c94a7 and esi,0xfffffff0 round size up to 16. No fourth argument is in the contiguous chain.
- R349 Card A: 0x7d06e8 is a ret-bounded callback body that loads 0xb782c8, tests it, pushes [esp+4] and calls eax. Its only global writer is 0x7d06d2. Three decoded E8 entries hit 0x7d06e8 at 0x7c9461, 0x7d1063 and 0x7d33df; direct jumps, absolute or RVA dword pointers and fake-target edges are zero.
- R349 Card B H3 literal: ten literal InitializeCriticalSection calls resolve to KERNEL32.dll slot 0x7e11f4 hint 426 and fall into ten distinct ret-bounded bodies. Only body 6 at 0x7cd9f5 references 0x87c2a8; 0x87c2a0 has one corpus reference at 0x7cd933 and none of the ten bodies. Tracked globals 0xb78b88/90/98 are zero in all ten bodies. Five unrelated bodies have vtable-like immediate writes while body 6 has none. Lead recompute _r349/lead/lead_recompute.txt: 61 of 61 assertions PASS, ALL_LEAD_ASSERTIONS_PASS=True. Evidence _r349/EVIDENCE_R349.md. Free HY4 tasks 2139 used 44 turns and 2140 used 10 turns, both requested 80, succeeded, no OVERTIME.
'''

LEDGER_APPEND = '''

## §1683
- R349 S349-R349-A verdict H1 qualified: 0x7c9430 to 0x7c9442 to 0x7c946e is the static producer chain. HeapAlloc slot 0x7e1278 at 0x7c94b3 takes handle 0xb78b9c, flags 0 and size rounded up to 16 by 0x7c94a4 add esi,0xf and 0x7c94a7 and esi,0xfffffff0. The contiguous cdecl push chain has three rows, not four. 0x7d06e8 loads global callback pointer 0xb782c8 and calls eax; three E8 entries hit it, with no jump or dword pointer entry.
- R349 S349-R349-B verdict H3 literal, structural H2: ten literal InitializeCriticalSection calls form ten distinct ret-bounded bodies. Only 0x7cd9f5 body references table 0x87c2a8; 0x87c2a0 is absent from all ten. No tracked global is referenced by any body. Unrelated bodies 0,2,3,4,5 have vtable-like immediate writes, so the literal H3 clause fires; body 6 has none and no shared state-table initialization mechanism is visible.
- Anchors: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, 0 parse failures; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Key bytes: 0x7c9430 ff35c482b700, 0x7c943a e803000000, 0x7c944d e81c000000, 0x7c94ad ff359c8bb700, 0x7c94b3 ff1578127e00, 0x7d06e8 a1c882b700, 0x7d06f5 ffd0, 0x7cda32 ff15f4117e00.
'''

LOCK_APPEND = '''

## YP · R17 第 349 轮（2026-12-05）· HeapAlloc 参数链与临界区调用点分组收口
- 问题：0x7c94b3 HeapAlloc 的静态参数是什么，0x7c945d 到 0x7d06e8 的分支体角色是什么；十处 InitializeCriticalSection 调用是否共享函数体或表 0x87c2a8 与 0x87c2a0。区分观察：紧邻 HeapAlloc 的压栈字节、IAT 槽解析、ret 边界、全局读写者、表引用与入口边。
- 裁定 A H1（限定）：四个体彼此独立。0x7c9430..0x7c9441 共 6 行，0x7c9442..0x7c946d 共 16 行，0x7c946e..0x7c94bb 共 30 行，0x7d06e8 到首个 ret 共 11 行且完整体 13 行。0x7c94b3 ff1578127e00 唯一解析为 KERNEL32.dll HeapAlloc hint 409；紧邻三个 cdecl 压栈是 0x7c94ad 句柄 0xb78b9c、0x7c94ab flags 0、0x7c94aa 大小 esi，0x7c94a4 与 0x7c94a7 将大小上舍入到 16，无第四个连续参数。0x7d06e8 从 0xb782c8 取函数指针并 call eax，唯一写在 0x7d06d2；三处 E8 入口 0x7c9461、0x7d1063、0x7d33df，跳转与指针入口 0，伪入口 0 边。0xb78b9c 唯一写 0x7cf6ca，0xb782c4 三读无写。
- 裁定 B H3（字面）/结构 H2：十处字面 InitializeCriticalSection 均指向槽 0x7e11f4 hint 426，分属十个不同 ret 边界体；仅 0x7cd9f5 体引用 0x87c2a8，0x87c2a0 语料唯一引用 0x7cd933 且不在十体内。十个体对 0xb78b88/90/98 引用全 0。体 0、2、3、4、5 有无关的 vtable 式立即数写，体 6 无，触发卡片字面 H3；结构上无跨调用点共享状态表初始化证据。
- 锚点：语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行失败 0；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。0x7c9430/ff35c482b700、0x7c943a/e803000000、0x7c944d/e81c000000、0x7c94ad/ff359c8bb700、0x7c94b3/ff1578127e00、0x7d06e8/a1c882b700、0x7d06f5/ffd0、0x7cda32/ff15f4117e00。
- 调度与复算：免费 HY4 任务 2139 申请 80 轮实际 44 轮、2140 申请 80 轮实际 10 轮，均成功无 OVERTIME；主会话 _r349/lead_recompute.txt 61/61 PASS，规则 D 独立复算与两卡结论一致。主会话复算更正五处口径：E8 入口实为 3 处、连续压栈为 3 个、负控字节窗口、0x87c2a0 唯一引用与回调体边界。
- 卫生：无 gamemd 启动、无整段 detail、无动态推断、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r349/EVIDENCE_R349.md。
'''

BOARD_APPEND = '''

## R349 · 2026-12-05 · HeapAlloc 参数链与临界区调用点分组
- A H1（限定）：0x7c94b3 HeapAlloc 槽 0x7e1278 的三个连续压栈为句柄 0xb78b9c、flags 0、上舍入到 16 的大小 esi；0x7d06e8 是全局函数指针回调，三处 E8 入口，零跳转或指针入口。
- B H3（字面）/结构 H2：十处 InitializeCriticalSection 分属十个体，仅 0x7cd9f5 体引用 0x87c2a8，0x87c2a0 不在十体内；无关体有 vtable 式写，体 6 无。
- 复算：_r349/lead_recompute.txt 61/61 PASS；免费 HY4 2139/2140 用 44/10 轮，无 OVERTIME；证据 _r349/EVIDENCE_R349.md。
- 卫生：无 gamemd 启动，无整段 detail，无孤儿进程，门禁/FACT_INDEX 未改，CR 全保持。
'''

def append_once(tag, text):
    path, exp_cr = FILES[tag]
    b = read_assert(path, exp_cr)
    bak, oldsha = wx_backup(tag, path, b)
    nb = b + text.encode('utf-8')
    assert nb.count(b'\r') == exp_cr, (tag, 'CR changed', nb.count(b'\r'))
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(nb)
    rb = read_assert(path, exp_cr)
    assert rb == nb, (tag, 'readback mismatch')
    print(tag, 'old', len(b), oldsha[:12], 'new', len(rb), sha(rb)[:12], 'cr', rb.count(b'\r'), 'backup', os.path.basename(bak))

append_once('COMMON', COMMON_APPEND)
append_once('LEDGER', LEDGER_APPEND)
append_once('LOCK', LOCK_APPEND)
append_once('BOARD', BOARD_APPEND)

bb = open(FILES['BOARD'][0], 'rb').read()
print('BOARD_LINES', bb.count(b'\n'))
assert bb.count(b'\n') <= 300
print('FOUR_PIECE_WRITE_OK')
