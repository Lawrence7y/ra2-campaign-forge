#!/usr/bin/env python3
"""R420 guarded writer: archive two oldest board sections, re-pin C16_FLOORS, append four-piece records.

Every target is backed up with wx in R17_LEAD_BASELINE, old sha256/CR are asserted, text is
written once, and readback verifies exact bytes. No CR-producing characters are added.
"""
from pathlib import Path
import hashlib
import re

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
R14 = ROOT / 'lead/next_re_20261117_r14'
BASE = ROOT / 'R17_LEAD_BASELINE'
TS = '20261206R420'

P_COMMON = R14 / 'R14_COMMON.md'
P_LEDGER = ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md'
P_LOCK = ROOT / 'lead/LEAD_LOCK'
P_BOARD = R14 / 'STATUS_BOARD.md'
P_ARCHIVE = R14 / 'BOARD_ARCHIVE.md'
P_GATE = R14 / 'check_disc.py'

SPEC = [
    (P_COMMON, '0f1212ed8dd4cf96aacef03a8d28ee0f95db31b4a1da85148da759eccaae6bde', 1081),
    (P_LEDGER, 'db3937b58356272bea8f3c0f3054fa63dbe9c24233eda3384a14d3d31402d34e', 337),
    (P_LOCK, 'b1cc6915fe557fc03a6742ee3397ff870d4f95ed6ff24c3f1bc09555b3fc7ecd', 137),
    (P_BOARD, '0fcd2f3a40beb9976eb374cad89b8543d0aebcc9d8b97c35ece2af464f2d2e4b', 0),
    (P_ARCHIVE, '7a7206838c8c328eaf7aee6a953e38e7f270159c9d17227261a8cc8900117488', 2952),
    (P_GATE, '5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153', 0),
]

ADD_COMMON = '''
## 2.707（2026-12-06 R420）0x47aa30 写回后对象传播与 C16_FLOORS 可重钉性
- 任务2382（Card A，HY4-free 请80/实际9轮，1.35min 无OVERTIME）：0x47aa30 从入口到首个 ret 仅 8 条指令，esi 来自 ecx，0x47aa3c 写 [esi]=0x7e1668，0x47aa42 mov eax,esi 后 0x47aa45 ret，写回后对象指针沿 eax 原样返回。13 个 E8 调用点实测目标均为 0x47aa30，但无任一调用点在 call 前于同一函数内写旧表 0x7e16b0；R419 的相邻旧表写实为 call 新表写回之后发生。全 .text 写旧表 6 处、新表 7 处，三条同函数旧→新覆盖链 +0x14。H1 仍无支持，H2 继续获支持但未闭合，H3 边界保留。
- 任务2383（Card B，HY4-free 请80/实际19轮，3.97min 无OVERTIME）：当前 C16_FLOORS 403 项且表 sha 与常量自洽；348/350 比正文实测高 2/12 字节，表外 290 节。R14 正文 2.474 重复两次（窗口 1301/1302），按门禁同节号取最小值 1301 可消除歧义；拟议新表 693 项、sha bfac7c2896484b0858e9a12cd46cbc901b0d4cd425db476c9faf7f77017b97cd、拟议脚本 83008 字节。反事实门禁 0 FAIL，C16d/C19/C20 全 ok；C10 按 GATE_VER 自检，不需同步 DISC_RECHECK 字节数。
- 主会话 _r420/lead/recompute.py 57/57 PASS：EXE sha 73201cc0..67476、当前 check_disc.py sha 5bec8916..f153 未变；FACT_INDEX 仍指 V657，未升版、未启动 gamemd.exe、未整段 detail、无孤儿进程。本轮落地重钉 check_disc.py 并归档看板最早两段。
'''

ADD_LEDGER = '''
## §1754（2026-12-06 R420）0x47aa30 对象传播与 C16 全量重钉裁定
- 0x47aa30 写回新表后 mov eax,esi 返回入口 this，13 个 E8 调用者无人在同一函数内先写旧表；三条同函数旧→新覆盖链继续支持同一对象覆盖，但跨对象生命周期仍未取得，H1 无支持、H2 未闭合、H3 保留。
- C16_FLOORS 具备机械重钉条件：693 项、sha bfac7c28..17b97cd、重复节 2.474 取最小窗 1301；内存模拟门禁 0 FAIL，C19/C20 仍 ok。FACT_INDEX_CURRENT.md 仍指 V657，未凭 V658 目录升版。
'''

ADD_LOCK = '''
## ABI · R17 第 420 轮（2026-12-06）· 0x47aa30 对象传播收窄与 C16_FLOORS 全量重钉

- 任务2382（Card A，HY4-free 请80/实际9轮，1.35min 无OVERTIME）：0x47aa30 入口 esi<-ecx，0x47aa3c 写新表 0x7e1668，0x47aa42 mov eax,esi 返回同一对象；13 个直接 E8 调用者无同一函数内先写旧表，三条 +0x14 旧→新覆盖链仍在。H1 不支持，H2 获支持但未闭合，守 H3。
- 任务2383（Card B，HY4-free 请80/实际19轮，3.97min 无OVERTIME）：C16_FLOORS 可机械重钉为 693 项，348=13706、350=12664、重复节 474 取 1301，sha bfac7c28..17b97cd；模拟门禁 0 FAIL，C19/C20 未变。
- 主会话 _r420/lead/recompute.py 57/57 PASS；本轮按写入纪律重钉 check_disc.py、归档看板最早两段并追加四件套；EXE/FACT_INDEX/V657 指针哈希未变，未启动 gamemd.exe、未整段 detail、无孤儿进程。
'''

ADD_BOARD = '''## R420（2026-12-06）0x47aa30 对象传播与 C16_FLOORS 全量重钉
- 任务2382(Card A HY4-free 请80/实际9轮，1.35min 无OVERTIME)：0x47aa30 写新表后 eax=esi 返回同一 this；13 个调用者无同一函数内先写旧表；三条 +0x14 旧→新覆盖链；H1 无支持、H2 未闭合、H3 保留。
- 任务2383(Card B HY4-free 请80/实际19轮，3.97min 无OVERTIME)：C16_FLOORS 重钉 693 项，348=13706/350=12664/474=1301，sha bfac7c28..17b97cd；模拟门禁 0 FAIL，C19/C20 ok。
- 主会话 _r420/lead/recompute.py 57/57 PASS；看板先归档最早 R371/R372 两段后追加本轮；重钉 check_disc.py 至 83008 字节；五项 CR OK(1081/137/337/0/2952)；未改 FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。
'''

SHA_RE = re.compile(r'^C16_FLOORS_SHA256\s*=\s*\'[0-9a-f]+\'', re.M)


def rd(p):
    return p.read_bytes()


def cr(b):
    return b.count(b'\r')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def backup(tag, data):
    h = sha(data)[:16]
    p = BASE / ('%s_%s_%s_x.bak' % (TS, tag, h))
    n = 0
    while p.exists():
        n += 1
        p = BASE / ('%s_%s_%s_x%d.bak' % (TS, tag, h, n))
    fd = p.open('xb')
    with fd as f:
        f.write(data)
    assert rd(p) == data
    return p


def recalc_gate(common_bytes, gate_bytes):
    text = gate_bytes.decode('utf-8')
    rc = common_bytes.decode('utf-8')
    rows = []
    cur = None
    buf = []
    for line in rc.split('\n'):
        m = re.match(r'^##\s+2\.(\d+)\b', line)
        if m:
            if cur is not None:
                rows.append((cur, len('\n'.join(buf).encode('utf-8'))))
            cur = int(m.group(1))
            buf = [line]
        elif cur is not None:
            buf.append(line)
    if cur is not None:
        rows.append((cur, len('\n'.join(buf).encode('utf-8'))))
    floors = {}
    for n, size in rows:
        floors[n] = min(size, floors.get(n, size))
    m = re.search(r'^C16_FLOORS\s*=\s*\{(.*?)^\}', text, re.S | re.M)
    assert m
    old = {int(k): int(v) for k, v in re.findall(r'^\s*(\d+):\s*(\d+),', m.group(1), re.M)}
    assert len(old) == 403 and old.get(348) == 13708 and old.get(350) == 12676
    old.update(floors)
    assert len(old) == 693
    digest = sha('\n'.join('%d:%d' % (k, old[k]) for k in sorted(old)).encode('utf-8'))
    assert digest == 'bfac7c2896484b0858e9a12cd46cbc901b0d4cd425db476c9faf7f77017b97cd'
    new_table = 'C16_FLOORS = {\n' + '\n'.join('    %d: %d,' % (k, old[k]) for k in sorted(old)) + '\n}'
    new_text = text[:m.start()] + new_table + text[m.end():]
    new_text, n = SHA_RE.subn(lambda mm: mm.group(0).split("'")[0] + "'" + digest + "'", new_text, count=1)
    assert n == 1
    return new_text.encode('utf-8'), len(old), digest


if __name__ == '__main__':
    old = {}
    for p, expected_sha, expected_cr in SPEC:
        data = rd(p)
        if expected_sha is not None:
            assert sha(data) == expected_sha, (p, 'sha')
        if expected_cr is not None:
            assert cr(data) == expected_cr, (p, 'CR')
        old[p] = data

    board_lines = old[P_BOARD].decode('utf-8').split('\n')
    assert old[P_BOARD].count(b'\r') == 0
    assert board_lines[0].startswith('## R371 ')
    assert board_lines[5].startswith('## R372 ')
    archived = '\n'.join(board_lines[:10]) + '\n'
    board_kept = '\n'.join(board_lines[10:])

    new_archive = old[P_ARCHIVE] + archived.encode('utf-8')
    new_board = board_kept.rstrip('\n').encode('utf-8') + b'\n\n' + ADD_BOARD.encode('utf-8')
    assert cr(new_archive) == 2952 and cr(new_board) == 0
    assert new_board.count(b'\n') == 258 and new_board.count(b'\n') <= 300

    new_gate, n_entries, gate_sha = recalc_gate(old[P_COMMON], old[P_GATE])
    assert len(new_gate) == 83008
    assert cr(new_gate) == 0

    new_common = old[P_COMMON] + ADD_COMMON.encode('utf-8')
    new_ledger = old[P_LEDGER] + ADD_LEDGER.encode('utf-8')
    new_lock = old[P_LOCK] + ADD_LOCK.encode('utf-8')
    for p, data in ((P_COMMON, new_common), (P_LEDGER, new_ledger), (P_LOCK, new_lock), (P_BOARD, new_board)):
        assert cr(data) == cr(old[p]), (p, 'CR after append')
    for addition in (ADD_COMMON, ADD_LEDGER, ADD_LOCK, ADD_BOARD):
        assert chr(96) not in addition, 'backtick in addition'
    assert '## 2.707' in new_common.decode('utf-8')
    assert '## §1754' in new_ledger.decode('utf-8')
    assert '## ABI · R17 第 420 轮（2026-12-06）· ' in new_lock.decode('utf-8')
    assert '## R420' in new_board.decode('utf-8')

    new = {P_COMMON: new_common, P_LEDGER: new_ledger, P_LOCK: new_lock,
           P_BOARD: new_board, P_ARCHIVE: new_archive, P_GATE: new_gate}
    tags = {P_COMMON: 'R14', P_LEDGER: 'LED', P_LOCK: 'LOCK', P_BOARD: 'BOARD',
            P_ARCHIVE: 'ARCHIVE', P_GATE: 'GATE'}
    baks = {p: backup(tags[p], old[p]) for p in old}

    for p, data in new.items():
        p.write_bytes(data)

    for p, data in new.items():
        assert rd(p) == data, (p, 'readback')
        assert rd(p).startswith(old[p]) or p in (P_BOARD, P_GATE), (p, 'append-only')
    print('ENTRIES', n_entries, 'GATE_SHA', gate_sha)
    for p, data in new.items():
        print('OK', tags[p], 'bak', baks[p].name, 'CR', cr(data), 'LF', data.count(b'\n'), 'bytes', len(data), 'sha16', sha(data)[:16])
    print('ALL SIX FILES UPDATED')
