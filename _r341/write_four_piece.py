#!/usr/bin/env python3
"""R341 four-piece writer with wx backups and strict pre/post verification."""
from pathlib import Path
import hashlib, datetime, sys

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
D = ROOT / 'lead/next_re_20261117_r14'
BAK = ROOT / 'R17_LEAD_BASELINE'
TS = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
TAG = 'R341'

expected = {
    'R14_COMMON.md': (1081, 21553, 3570521),
    'LEAD_LOCK': (137, 13087, 2599535),
    'GOAL_THREE_TARGETS_20261018.md': (337, 53289, 6419908),
    'STATUS_BOARD.md': (0, 262, 45425),
    'BOARD_ARCHIVE.md': (2952, 13671, 2421558),
}
paths = {k: D / k for k in expected}
paths['LEAD_LOCK'] = ROOT / 'lead/LEAD_LOCK'
paths['GOAL_THREE_TARGETS_20261018.md'] = ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md'

def sha(b):
    return hashlib.sha256(b).hexdigest()[:12]

def stats(b):
    return b.count(b'\r'), b.count(b'\n'), len(b)

old = {}
for k, p in paths.items():
    b = p.read_bytes()
    got = stats(b)
    assert got == expected[k], (k, 'baseline mismatch', got, expected[k])
    old[k] = b
    print('PRE', k, 'sha', sha(b), 'CR', got[0], 'LF', got[1], 'bytes', got[2])

# Board: archive first two segments, then append R341 record.
board = old['STATUS_BOARD.md'].decode('utf-8')
lines = board.splitlines(keepends=True)
starts = [i for i, l in enumerate(lines) if l.startswith('## ')]
assert len(starts) >= 3
seg = ''.join(lines[starts[0]:starts[2]])
assert 'R323F 静态本体收口' in seg and 'R323G 静态本体收口' in seg
assert len(lines) == 262
new_board_lines = lines[starts[2]:]
new_board_lines.append(''.join([
    '## R341 · 2026-12-05 · CRT 版本全局零读者与 0x7cf77f 上游直接调用\n',
    '- Q1 H2：0xb781c8/0xb781cc/0xb781d0/0xb781d4 语料各 1 条写、零读、零取址；PE 各 1 处小端序列全在 .text 写指令内部，.rdata/.data/.rsrc/.detour/头均 0。四条写来自 GetVersion 结果拆分，判为只写 CRT 版本簿记，非游戏状态。\n',
    '- Q2 H1：0x7cf77f 至 0x7cf79b 最小 ret 有界函数入口 0x7cf77f，有唯一直调 0x7cf6d1（e8a9000000，位于 0x7cf6b1..0x7cf6e8）；进入区间控制流边 0、地址指针 0；0x7cf792 test eax,eax 使 0x7cf799 jne 方向静态不可判定。\n',
    '- 免费 HY4 任务 2113 用 38 轮且有 OVERTIME 17.85 对 8.0 分，2114 用 9 轮无 OVERTIME，均申请 80 轮；主会话规则 D 一脚本复算全部 PASS。\n',
    '- 看板先归档最早两段；无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r341/EVIDENCE_R341.md。\n',
]))
new_board = ''.join(new_board_lines).encode('utf-8')
assert len(new_board_lines) == 252, len(new_board_lines)
assert new_board.count(b'\r') == 0

new_archive = old['BOARD_ARCHIVE.md'] + seg.encode('utf-8')

r14_add = '''\n## 2.628\nR341 static closure. The four CRT startup globals 0xb781c8, 0xb781cc, 0xb781d0 and 0xb781d4 have exactly four decoded corpus rows and all are writes at 0x7cd861, 0x7cd858, 0x7cd84d and 0x7cd83f; readers, address-taken references and non-code pointer entries are all zero. Linear decoding identifies the values as GetVersion result byte splits, so they are write-only CRT version bookkeeping rather than game state. The interval 0x7cf77f..0x7cf79b is a separate ret-bounded function entered by unique direct call 0x7cf6d1 e8a9000000 from body 0x7cf6b1..0x7cf6e8; the 0x7cf799 jne direction still depends on the runtime eax from HeapAlloc and remains statically undeterminable. Free HY4 tasks 2113 38 turns with OVERTIME and 2114 9 turns, both 80 requested; lead rule-D recompute all PASS. Evidence _r341/EVIDENCE_R341.md. No gate or FACT_INDEX edit.\n'''
led_add = '''\n## §1675\nR341 static closure. Whole-corpus and PE checks confirm the four globals written by the CRT entry are write-only GetVersion-derived version fields, with no decoded reader or pointer entry. The reset interval entry 0x7cf77f has one direct caller at 0x7cf6d1 inside the HeapCreate wrapper, restoring external reachability through CRT entry 0x7cd80f to 0x7cd868 and 0x7cf6b1; whether 0x7cf799 jne enters reset 0x7cf79c still requires dynamic ZF evidence. Free HY4 tasks 2113 38 turns with OVERTIME and 2114 9 turns, both 80 requested; lead rule-D recompute all PASS. Evidence _r341/EVIDENCE_R341.md. No gate or FACT_INDEX edit.\n'''
lock_add = '''## YH · R17 第 341 轮（2026-12-05）· CRT 版本全局零读者与 0x7cf77f 上游直接调用
- Q1 裁定 H2：0xb781c8、0xb781cc、0xb781d0、0xb781d4 语料各 1 行且全为写，读者、取址、PE 非代码指针全 0；四条写来自 GetVersion 结果拆分，是只写 CRT 版本簿记，不作游戏状态。
- Q2 裁定 H1：0x7cf77f 至 0x7cf79b 是 ret 有界独立函数，入口 0x7cf77f 由 0x7cf6d1 e8a9000000 直调，所在体 0x7cf6b1..0x7cf6e8；区间控制流边与地址指针均 0，0x7cf799 jne 受 0x7cf792 test eax,eax 控制，ZF 静态不可判定。外部链 0x7cd80f 至 0x7cd868 至 0x7cf6b1 至 0x7cf77f 成立，是否进入 0x7cf79c 需 win-main 动态证据。
- 锚点：语料 sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行失败 0；PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476；四写字节 8915d481b700、890dd081b700、890dcc81b700、a3c881b700；直调 e8a9000000、jne 7501、ret c3。
- 调度与复算：免费 HY4 任务 2113 用 38 轮，OVERTIME 17.85 分对 8.0 分，2114 用 9 轮无 OVERTIME，均申请 80 轮；MAX_SUBAGENTS=3 并发两卡。主会话 _r341/lead_recompute.py 正反控与双哈希全部 PASS。
- 卫生：看板归档最早两段后追加第 341 轮记录，行数 256；无 gamemd 启动、无整段 detail、无动态推断、无孤儿进程，门禁/FACT_INDEX 未改。证据 _r341/EVIDENCE_R341.md。
'''
updates = {
    'R14_COMMON.md': old['R14_COMMON.md'] + r14_add.encode('utf-8'),
    'GOAL_THREE_TARGETS_20261018.md': old['GOAL_THREE_TARGETS_20261018.md'] + led_add.encode('utf-8'),
    'LEAD_LOCK': old['LEAD_LOCK'] + lock_add.encode('utf-8'),
    'STATUS_BOARD.md': new_board,
    'BOARD_ARCHIVE.md': new_archive,
}
expected_after = {
    'R14_COMMON.md': (1081, None, None),
    'LEAD_LOCK': (137, None, None),
    'GOAL_THREE_TARGETS_20261018.md': (337, None, None),
    'STATUS_BOARD.md': (0, 256, None),
    'BOARD_ARCHIVE.md': (2952, None, None),
}
for k, b in updates.items():
    cr, lf, n = stats(b)
    assert cr == expected_after[k][0], (k, 'CR', cr)
    if expected_after[k][1] is not None:
        assert lf == expected_after[k][1], (k, 'LF', lf)
    if k == 'STATUS_BOARD.md':
        assert b.count(b'\n') <= 300
    bak = BAK / f'{TS}_{TAG}_{k.replace(".md", "").replace("_20261018", "")}_wx.bak'
    with bak.open('xb') as f:
        f.write(old[k])
    print('BACKUP', bak.name, sha(old[k]))

for k, b in updates.items():
    tmp = paths[k].with_suffix(paths[k].suffix + '.r341.tmp')
    assert not tmp.exists()
    with tmp.open('xb') as f:
        f.write(b)
        f.flush()
        import os
        os.fsync(f.fileno())
    assert tmp.read_bytes() == b
    tmp.replace(paths[k])
    got = paths[k].read_bytes()
    assert got == b and sha(got) == sha(b)
    print('WRITE', k, 'sha', sha(got), 'CR', got.count(b'\r'), 'LF', got.count(b'\n'), 'bytes', len(got))

print('FOUR_PIECE_WRITES_OK')
