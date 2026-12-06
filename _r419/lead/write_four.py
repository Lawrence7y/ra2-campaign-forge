#!/usr/bin/env python3
"""R419 four-piece append with wx backups, sha/CR assertions, one-shot writes and readback."""
import hashlib, os

ROOT = '/home/t628/projects/ra2-campaign-forge'
BD = os.path.join(ROOT, 'R17_LEAD_BASELINE')
TS = '20261206R419'

SPEC = {
    'R14': (os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md'),
            'b50bf57f32a4e3c4', 1081,
            '''
## 2.706（2026-12-06 R419）两虚表写回模板上层链收窄与 V658 回退复核
- 任务2379（Card A，HY4-free 请80/实际27轮，7.23min 无OVERTIME）：十处 c706 写回点逐条复现，对象指针均 esi<-ecx；0x4739f0/0x473a30/0x473a80 三个 A 组函数入口首条 call 均转入 B 组写回函数 0x47aa30；0x535a70 与 0x759510 在同一 [esi] 先写 0x7e16b0 后写 0x7e1668。写回地址本身 E8 调用者均 0；函数入口按主会话统一口径为 15/0/0/0/0/0/0/0。H1 与本证据相悖，H2 获显著支持但缺生命周期闭合，保守仍在 H3 边界内。
- 任务2380（Card B，HY4-free 请80/实际1轮，15.12min 有OVERTIME）：当前指针仍声明 V657，sha/字节/行数与磁盘 V657 逐项一致；V658 仅 1 个 FACT_INDEX.tsv，572925 字节，sha 55b34749..，与 V657 唯一差异为 F01 的 R294 statement/evidence_paths 追加，D7/逐 fid/底数关键词命中均 0。门禁 exit 1、C19/C20 ok，2 FAIL 仍仅 C16/C16b；C20 只校验三方同路径，不能判当前版。裁定维持 V657，禁止凭 V658 目录存在升版。
- 主会话 _r419/lead/recompute.py 98/98 PASS：EXE sha 73201cc0..67476、check_disc.py sha 5bec8916..f153、V657/V658 指针与两版 sha/字节/行数一致；未改 check_disc.py/FACT_INDEX、未升版、未启动 gamemd.exe、未整段 detail、无孤儿进程。
'''),
    'LED': (os.path.join(ROOT, 'lead/GOAL_THREE_TARGETS_20261018.md'),
            'e48cdd86861321cd', 337,
            '''
## §1753（2026-12-06 R419）写回模板上层链与 V658 回退复核
- 0x7e16b0/0x7e1668 的十处 c706 写回点均写 [esi] 且 esi 来自 ecx。三个 A 组入口 0x4739f0/0x473a30/0x473a80 首条 call 转入 B 组写回函数 0x47aa30；0x535a70/0x759510 与 0x4019a0 同形，在同一 [esi] 先写旧表后写新表。H1 独立类被削弱，H2 获支持；因旧表写后生命周期与运行期轨迹未取得，不强行定案。
- V658 与 V657 的唯一差异是 F01 的 R294 statement/evidence_paths 追加，不是 D7 逐 fid 底数；V658 目录无 D7/fid/evidence/底数文件。FACT_INDEX_CURRENT.md 仍自洽指向 V657，门禁 C19/C20 ok 且 2 FAIL 仅 C16/C16b。维持 V657，先写目录后改指针的三方同步条件未满足，禁止静默升版。
'''),
    'LOCK': (os.path.join(ROOT, 'lead/LEAD_LOCK'),
             '5b3b295123cb2637', 137,
             '''
## ABH · R17 第 419 轮（2026-12-06）· 写回模板上层链收窄与 V658 回退复核

- 任务2379（Card A，HY4-free 请80/实际27轮，7.23min 无OVERTIME）：十处 c706 写回点 esi<-ecx；三个 A 组函数入口首条 call 转入 B 组 0x47aa30；0x535a70/0x759510 与 0x4019a0 同形，同一 [esi] 先写 0x7e16b0 后写 0x7e1668。H1 被削弱，H2 获显著支持但生命周期未闭合，仍守 H3 边界。
- 任务2380（Card B，HY4-free 请80/实际1轮，15.12min 有OVERTIME）：V658 与 V657 唯一差异为 F01 的 R294 追加，D7/逐 fid/底数关键词 0 命中；指针仍自洽指向 V657；gate 2 FAIL 仅 C16/C16b，C19/C20 ok。维持 V657，禁止凭目录存在升版。
- 主会话 _r419/lead/recompute.py 98/98 PASS；EXE/门禁指针哈希不变，未改 check_disc.py/FACT_INDEX、未升版、未启动 gamemd.exe、未整段 detail、无孤儿进程。下轮继续追两表写后生命周期与 C16 重钉。
'''),
}

BOARD = os.path.join(ROOT, 'lead/next_re_20261117_r14/STATUS_BOARD.md')
ARCHIVE = os.path.join(ROOT, 'lead/next_re_20261117_r14/BOARD_ARCHIVE.md')
BOARD_SHA = 'a57726a66ed31a47'
ARCHIVE_SHA = '7a7206838c8c328e'
BOARD_ADDITION = '''## R419（2026-12-06）两虚表写回模板上层链收窄与 V658 回退复核
- 任务2379(Card A HY4-free 请80/实际27轮，7.23min 无OVERTIME)：十处 c706 写回点 esi<-ecx；三个 A 组入口首条 call 转入 0x47aa30；0x535a70/0x759510 同一 [esi] 先 0x7e16b0 后 0x7e1668；H1 削弱，H2 获支持但生命周期未闭合。
- 任务2380(Card B HY4-free 请80/实际1轮，15.12min 有OVERTIME)：V658 仅 F01 R294 追加，D7/逐 fid/底数 0 命中；指针仍 V657，gate C19/C20 ok，2 FAIL 仅 C16/C16b；维持 V657 禁止凭目录存在升版。
- 主会话 _r419/lead/recompute.py 98/98 PASS；看板先归档最早 R371/R372 两段再追加本轮；五项 CR OK(1081/137/337/0/2952)；未改门禁/FACT_INDEX、未启动 gamemd.exe、未整段 detail、无孤儿进程。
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

for tag in ('R14', 'LED', 'LOCK'):
    path, sha, expected_cr, _add = SPEC[tag]
    assert hashlib.sha256(old[tag]).hexdigest()[:16] == sha, (tag, 'old sha')
    assert cr(old[tag]) == expected_cr, (tag, 'old CR')
assert hashlib.sha256(board_old).hexdigest()[:16] == BOARD_SHA
assert cr(board_old) == 0
assert hashlib.sha256(archive_old).hexdigest()[:16] == ARCHIVE_SHA
assert cr(archive_old) == 2952
assert board_old.count(b'\n') < 260, ('board no-archive precondition', board_old.count(b'\n'))

baks = {tag: backup(tag, data) for tag, data in old.items()}

lines = board_old.decode('utf-8').split('\n')
starts = [i for i, l in enumerate(lines) if l.startswith('## R')]
assert len(starts) >= 3
archive_new = archive_old
board_new = (board_old.rstrip(b'\n') + b'\n\n' + BOARD_ADDITION.encode('utf-8'))
assert cr(archive_new) == 2952 and cr(board_new) == 0
assert board_new.count(b'\n') <= 300, ('board lines', board_new.count(b'\n'))
assert chr(96) not in BOARD_ADDITION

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

assert read(ARCHIVE) == archive_new
assert read(BOARD) == board_new and board_new.decode('utf-8').find('## R419') > 0
assert read(BOARD).count(b'\n') <= 300 and cr(read(BOARD)) == 0
for tag in ('R14', 'LED', 'LOCK'):
    path, _sha, expected_cr, addition = SPEC[tag]
    now = read(path)
    assert now == old[tag] + addition.encode('utf-8'), (tag, 'readback')
    assert now.startswith(old[tag]), (tag, 'append-only')
    assert cr(now) == expected_cr, (tag, 'new CR', cr(now))
    print('OK', tag, 'bak', os.path.basename(baks[tag]), 'CR', cr(now), 'LF', now.count(b'\n'), 'append_bytes', len(now) - len(old[tag]))
print('OK BOARD', 'bak', os.path.basename(baks['BOARD']), 'CR', cr(board_new), 'LF', board_new.count(b'\n'), 'archived_sections', 0)
print('OK ARCHIVE', 'bak', os.path.basename(baks['ARCHIVE']), 'CR', cr(archive_new), 'LF', archive_new.count(b'\n'), 'append_bytes', len(archive_new) - len(archive_old))
print('ALL SIX FILES UPDATED')
