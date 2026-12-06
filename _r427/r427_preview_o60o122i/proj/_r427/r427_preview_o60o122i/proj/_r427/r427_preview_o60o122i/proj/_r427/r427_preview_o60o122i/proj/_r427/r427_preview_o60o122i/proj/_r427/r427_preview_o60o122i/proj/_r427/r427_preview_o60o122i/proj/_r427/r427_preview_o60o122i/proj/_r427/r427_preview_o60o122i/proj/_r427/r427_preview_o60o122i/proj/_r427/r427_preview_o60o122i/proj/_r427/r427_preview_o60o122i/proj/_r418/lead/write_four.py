#!/usr/bin/env python3
"""R418 四件套追加与看板归档：wx 备份 -> sha256/CR 断言 -> 一次性写入 -> 回读校验。"""
import hashlib, os

ROOT = '/home/t628/projects/ra2-campaign-forge'
BD = os.path.join(ROOT, 'R17_LEAD_BASELINE')
TS = '20261206R418'

SPEC = {
    'R14': (os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md'),
            '661782fd9f318743e2c64de8864f09292cca4a73982fddaa516f5bcdf86861b2', 1081,
            '''
## 2.705（2026-12-06 R418）C11 十二个 landable id 现态裁定与两虚表语义分离边界
- 任务2376（Card A，HY4-free 请80/实际16轮，4.33min 无OVERTIME）：12 个 landable id（3,4,11,12,13,14,15,17,22,26,27,28）现态全部 claims-none/unverifiable，0 个 FAIL、0 个 frozen、0 个 ok；冻结档是另一组不相交的 12 个 id。门禁实跑 C11 ok=0 fail=0 frozen-unverifiable=12 claims-none=19，C17 checked=0 impossible=0，C18 明示 zero is STRUCTURAL。R137「5 FAIL」为文档过期：id 3/4/22/27/28 的时间上不可能自述行已在 R129 从「有」降级为「无」，C17_PIN 塌成空集（sha e3b0c442..）；当前 gate 的两项 FAIL 仅 C16 与 C16b。
- 任务2377（Card B，HY4-free 请80/实际5轮，5.50min 无OVERTIME）：0x4019a0 共 17 条指令，先写 0x7e16b0（0x4019a6）后写 0x7e1668（0x4019ba）；0x401950 共 12 条指令，仅在 0x401953 写 0x7e1668。两表各 17 个 .text 函数槽，按值共享 3 槽（0x401940/0x65d150/0x65d190），首槽分别为 0x4019a0 与 0x401950；全节 c706 写回 A 6 处、B 7 处，写回地址集合无交集但存在邻近函数族的模板式复用。0x7e16b0 在 0x4019a0 之外仍有 5 处写点，H2（覆盖后旧表不再可达）否证；静态证据不足以在 H1（两个独立类各一张表）与 H2 间唯一判定，落 H3。
- 主会话 _r418/lead/recompute.py 34/34 PASS：EXE/三节哈希不变，两卡关键数字与正反控一致；未改 check_disc.py/FACT_INDEX、未升版、未启动 gamemd.exe、未整段 detail、无孤儿进程。
'''),
    'LED': (os.path.join(ROOT, 'lead/GOAL_THREE_TARGETS_20261018.md'),
            '4727530cb41ca0ca6dece0ec9a92ff499504fea222259ba8d958e6443737bbc5', 337,
            '''
## §1752（2026-12-06 R418）C11 现态定论与两虚表 H3 边界
- C11 十二 landable id 现态全部 claims-none/unverifiable，C11 ok=0 fail=0、C17 checked=0、C18 structural zero；「永不 FAIL」来源于 claims-none 与冻结档结构性不可证，非门禁 bug。R137「5 FAIL」已过期，5 条时间不可能自述行在 R129 降级，现态 gate 2 FAIL 仅 C16/C16b。
- 0x7e16b0/0x7e1668 各有 17 槽、共享 3 个函数槽，首槽构造子 0x4019a0/0x401950 不同；c706 写回 6/7 处且地址集合无交集，旧表在构造子外仍有 5 处写点。H2 否证、H1 未证，按卡面判据落 H3：静态写点与槽证据不足以唯一判定两个独立类与版本覆盖，待运行期对象轨迹或 RTTI/符号交叉验证，本轮不猜类名、不升版。
'''),
    'LOCK': (os.path.join(ROOT, 'lead/LEAD_LOCK'),
             '329ca23bb416b59d5b2c74d0ca93823f44cf915db04a6a90f091d61ad83c09f7', 137,
             '''
## ABG · R17 第 418 轮（2026-12-06）· C11 现态裁定与两虚表语义分离边界

- 任务2376（Card A，HY4-free 请80/实际16轮，4.33min 无OVERTIME）：12 个 landable id 全为 claims-none/unverifiable，0 FAIL/0 frozen/0 ok；R137「5 FAIL」为文档过期，5 条自述行在 R129 已降级；当前 gate 2 FAIL 仅 C16/C16b，C11/C17/C18 均为结构性 0。
- 任务2377（Card B，HY4-free 请80/实际5轮，5.50min 无OVERTIME）：0x7e16b0/0x7e1668 各 17 槽、共享 3 槽，首槽构造子 0x4019a0/0x401950 不同；c706 写回 6/7 处、地址无交集，0x4019a0 外仍有 5 处旧表写点，H2 否证、H1 未证，落 H3。
- 主会话 _r418/lead/recompute.py 34/34 PASS；EXE/三节哈希不变，未改门禁/FACT_INDEX、未升版、未启动 gamemd.exe、未整段 detail、无孤儿进程。V659 升版仍待 R413..R418 六组证据按 V658 回退史与 G2/G3f 门禁现态核对，禁止静默升版或预估回填。
'''),
}

BOARD = os.path.join(ROOT, 'lead/next_re_20261117_r14/STATUS_BOARD.md')
ARCHIVE = os.path.join(ROOT, 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md')
BOARD_SHA = 'ea8f4448124ca408f7aadb1e219523207992a31c50a2adc80e8b61969e7b05c1'
ARCHIVE_SHA = '3ec4e5c1ed38a8e69c22cd39417e7232b0d3b75bd9a889ff6a506181bce38758'
BOARD_ADDITION = '''## R418（2026-12-06）C11 现态裁定与两虚表语义分离边界
- 任务2376(Card A HY4-free 请80/实际16轮，4.33min 无OVERTIME)：12 个 landable id 全为 claims-none/unverifiable，C11/C17/C18 结构性 0；R137「5 FAIL」过期，gate 现态 2 FAIL 仅 C16/C16b。
- 任务2377(Card B HY4-free 请80/实际5轮，5.50min 无OVERTIME)：0x7e16b0/0x7e1668 各 17 槽、共享 3 槽，写回 6/7 处地址无交集；H2 否证、H1 未证，落 H3。
- 主会话 _r418/lead/recompute.py 34/34 PASS；看板先归档最早 R369/R370 两段再追加本轮；五项 CR OK(1081/137/337/0/2952)；未改门禁/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。
'''

def read(p):
    with open(p, 'rb') as f:
        return f.read()

def cr(b):
    return b.count(b'\r')

def backup(tag, data):
    h = hashlib.sha256(data).hexdigest()[:12]
    base = '%s_%s_%s_x.bak' % (TS, tag, h)
    p = os.path.join(BD, base)
    n = 0
    while os.path.exists(p):
        n += 1
        p = os.path.join(BD, '%s_%s_%s_x%d.bak' % (TS, tag, h, n))
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    assert read(p) == data, ('backup readback', tag)
    return p

old = {}
for tag, (path, sha, _cr, _add) in SPEC.items():
    old[tag] = read(path)
board_old = read(BOARD)
archive_old = read(ARCHIVE)
old['BOARD'] = board_old
old['ARCHIVE'] = archive_old

# sha/CR preconditions.
for tag in ('R14', 'LED', 'LOCK'):
    path, sha, expected_cr, _add = SPEC[tag]
    assert hashlib.sha256(old[tag]).hexdigest() == sha, (tag, 'old sha')
    assert cr(old[tag]) == expected_cr, (tag, 'old CR')
assert hashlib.sha256(board_old).hexdigest() == BOARD_SHA
assert cr(board_old) == 0
assert hashlib.sha256(archive_old).hexdigest() == ARCHIVE_SHA
assert cr(archive_old) == 2952
assert board_old.count(b'\n') >= 260, ('board archive precondition', board_old.count(b'\n'))

# Back up all six files before any write.
baks = {tag: backup(tag, data) for tag, data in old.items()}

# Build board/archive bytes: move earliest two sections to archive.
lines = board_old.decode('utf-8').split('\n')
starts = [i for i, l in enumerate(lines) if l.startswith('## R')]
assert len(starts) >= 3
cut = starts[2]
assert lines[starts[0]].startswith('## R369') and lines[starts[1]].startswith('## R370')
archived = '\n'.join(lines[:cut]).rstrip('\n') + '\n'
remaining = '\n'.join(lines[cut:]).lstrip('\n')
archive_new = archive_old + b'\n' + archived.encode('utf-8')
board_new = (remaining.rstrip('\n') + '\n\n' + BOARD_ADDITION).encode('utf-8')
assert cr(archive_new) == 2952 and cr(board_new) == 0
assert board_new.count(b'\n') <= 300, ('board lines', board_new.count(b'\n'))
assert chr(96) not in BOARD_ADDITION

# One-shot writes.
with open(ARCHIVE, 'wb') as f:
    f.write(archive_new)
with open(BOARD, 'wb') as f:
    f.write(board_new)
for tag in ('R14', 'LED', 'LOCK'):
    path, _sha, expected_cr, addition = SPEC[tag]
    assert chr(96) not in addition, (tag, 'backtick')
    assert cr(addition.encode('utf-8')) == 0, (tag, 'addition CR')
    new = old[tag] + addition.encode('utf-8')
    with open(path, 'wb') as f:
        f.write(new)

# Readback verification.
assert read(ARCHIVE) == archive_new and read(ARCHIVE).startswith(archive_old)
assert read(BOARD) == board_new and board_new.decode('utf-8').find('## R418') > 0
assert read(BOARD).count(b'\n') <= 300 and cr(read(BOARD)) == 0
for tag in ('R14', 'LED', 'LOCK'):
    path, _sha, expected_cr, addition = SPEC[tag]
    now = read(path)
    assert now == old[tag] + addition.encode('utf-8'), (tag, 'readback')
    assert now.startswith(old[tag]), (tag, 'append-only')
    assert cr(now) == expected_cr, (tag, 'new CR', cr(now))
    print('OK', tag, 'bak', os.path.basename(baks[tag]), 'CR', cr(now), 'LF', now.count(b'\n'), 'append_bytes', len(now) - len(old[tag]))
print('OK BOARD', 'bak', os.path.basename(baks['BOARD']), 'CR', cr(board_new), 'LF', board_new.count(b'\n'), 'archived_sections', 2)
print('OK ARCHIVE', 'bak', os.path.basename(baks['ARCHIVE']), 'CR', cr(archive_new), 'LF', archive_new.count(b'\n'), 'append_bytes', len(archive_new) - len(archive_old))
print('ALL SIX FILES UPDATED')
