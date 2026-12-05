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
    p = ROOT + '/R17_LEAD_BASELINE/20261205T' + STAMP + '_R348_' + tag + '_wx.bak'
    assert not os.path.exists(p), p
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(b)
    return p, sha(b)

COMMON_APPEND = '''

## 2.635
- R348 Card A H3 qualified: 0x7c9430 is the local helper called immediately after push 0x18 in 0x7cd9f5 and is the static producer candidate for the 0x18-byte object path. Its ret-bounded body 0x7c9430..0x7c9441 has six rows and no direct IAT call. The nested chain 0x7c943a call 0x7c9442, 0x7c944d call 0x7c946e reaches the 0x7c94b3 HeapAlloc IAT slot 0x7e1278, so HeapAlloc is not inside the literal 0x7c9430 body.
- R348 Card A H3: 0x7cda32 is not the only static InitializeCriticalSection call. Whole-corpus literal-slot counts are 10 InitializeCriticalSection, 35 EnterCriticalSection, 49 LeaveCriticalSection and 5 HeapAlloc. 0x7c93f5 is not an instruction row. The four target windows have zero tracked-global references and zero vtable-like immediate writes. E8 edges are 54, 10, 172 and 0 for 0x7c9430, 0x7cd917, 0x7c93e8 and 0x7c93f5.
- R348 Card B H1: table 0x87c2a8 has four TSV references: 0x7cd991 absolute table-base load, and 0x7cd9fc, 0x7cda04, 0x7cda5c scaled eax*4 accesses. Guard 0x87c584 has five references and a static dword f8030000 = 0x3f8. No instruction encodes a fixed upper-bound immediate and no adjacent dword is referenced as a bound. Lead recompute _r348/lead/lead_recompute.txt: 79 of 79 assertions PASS, ALL_LEAD_ASSERTIONS_PASS=True. Evidence _r348/EVIDENCE_R348.md. Free HY4 tasks 2136 used 21 turns and 2137 used 25 turns, both requested 80, succeeded, no OVERTIME.
'''

LEDGER_APPEND = '''

## §1682
- R348 S348-R348-A verdict H3 qualified: 0x7c9430 is the direct push-0x18 callee from 0x7cd9f5 and a static producer candidate, but not a literal-body allocator; its nested chain 0x7c9442 to 0x7c946e contains 0x7c94b3 HeapAlloc. Whole-corpus InitializeCriticalSection literal IAT calls are 10, so 0x7cda32 is not unique. 0x7c93f5 has no TSV row. Four target windows have zero 0xb78b88/90/98 references and zero vtable immediate writes. E8 entry edges: 54, 10, 172, 0.
- R348 S348-R348-B verdict H1: 0x87c2a8 has 4 references, all in table-base or eax*4 scaled form; 0x87c584 has 5 references including a write at 0x7cf778; static dword 0x3f8 is data, not an instruction-immediate bound. No fixed index upper bound is visible from static bytes, and no runtime index claim is made.
- Anchors: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows, 0 parse failures; PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Key bytes: 0x7cda0e 6a18, 0x7cda10 e81bbaffff, 0x7cda32 ff15f4117e00, 0x7cd9fc 833c85a8c2870000, 0x7cda04 8d3485a8c28700, 0x7cda5c ff3485a8c28700, 0x7c9473 3b3584c58700.
'''

LOCK_APPEND = '''

## YO · R17 第 348 轮（2026-12-05）· 0x7c9430 生产者链与 0x87c2a8 索引静态上界核验
- 问题：0x7c9430、0x7cd917、0x7c93e8 与 0x7c93f5 是否为独立 helper，0x7c9430 是否为 0x18 字节对象生产者，0x7cda32 是否唯一静态初始化点；0x87c2a8 索引是否有静态上界。区分观察：push 0x18 后紧邻 E8 目标、字面 IAT 槽调用计数、表引用寻址形式与附近 PE dword。
- 裁定 A H3（限定）：0x7c9430..0x7c9441 共 6 行，0x7c943a call 0x7c9442，经 0x7c944d call 0x7c946e 到达 0x7c94b3 HeapAlloc 槽 0x7e1278；HeapAlloc 不在 0x7c9430 字面体内。0x7cd917 体 0x7cd90c..0x7cd93b 13 行，0x7c93e8 体 0x7c93e8..0x7c9416 20 行，0x7c93f5 无 TSV 行。四窗口对 0xb78b88/90/98 和 vtable 立即数写入全 0。字面槽调用计数 InitializeCriticalSection 10、EnterCriticalSection 35、LeaveCriticalSection 49、HeapAlloc 5；0x7cda32 非唯一。入口 E8 边 0x7c9430=54、0x7cd917=10、0x7c93e8=172、0x7c93f5=0。
- 裁定 B H1：0x87c2a8 共 4 处引用，0x7cd991 是绝对表基载入，0x7cd9fc、0x7cda04、0x7cda5c 均为 eax*4 缩放访问。0x87c584 共 5 处引用，静态 dword f8030000 即 0x3f8；0x7cd9fc 的索引来自寄存器 eax，0x7c9473 的上界来自内存操作数，非立即数。附近 33 个 dword 无 0x3f8、0x3f9、0x1000 且无指令引用相邻全局为上界，不作运行期索引断言。
- 锚点：语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行失败 0；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。0x7cda0e/6a18、0x7cda10/e81bbaffff、0x7cda32/ff15f4117e00、0x7cd9fc/833c85a8c2870000、0x7cda04/8d3485a8c28700、0x7cda5c/ff3485a8c28700、0x7c9473/3b3584c58700。
- 调度与复算：免费 HY4 任务 2136 申请 80 轮实际 21 轮、2137 申请 80 轮实际 25 轮，均成功无 OVERTIME；主会话 _r348/lead_recompute.txt 79/79 PASS，规则 D 独立复算与两卡结论一致。修订一处主会话复算断言：嵌套 HeapAlloc 边缘位于 0x7c946e 体而非 0x7c9442 字面体。
- 卫生：无 gamemd 启动、无整段 detail、无动态推断、无孤儿取证进程，门禁/FACT_INDEX 未改。证据 _r348/EVIDENCE_R348.md。
'''

BOARD_APPEND = '''

## R348 · 2026-12-05 · 0x7c9430 生产者链与 0x87c2a8 静态索引上界
- A H3：0x7c9430..0x7c9441 6 行是 push 0x18 后紧邻目标；HeapAlloc 位于嵌套 0x7c946e 体 0x7c94b3。字面 InitializeCriticalSection 调用 10 处，0x7cda32 非唯一；0x7c93f5 无 TSV 行。入口边 54/10/172/0。
- B H1：0x87c2a8 4 处引用全为表基或 eax*4 缩放；0x87c584 静态 0x3f8 是数据，无指令立即数上界；不作运行期索引断言。
- 复算：_r348/lead_recompute.txt 79/79 PASS；免费 HY4 2136/2137 用 21/25 轮，无 OVERTIME；证据 _r348/EVIDENCE_R348.md。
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
