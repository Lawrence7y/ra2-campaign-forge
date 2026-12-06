#!/usr/bin/env python3
# R469 four-piece append, gate re-pin and gate regression, all with wx backups and CR assertions.
import os
import re
import io
import sys
import time
import shutil
import hashlib
import subprocess

BASE = '/home/t628/projects/ra2-campaign-forge'
GATE = os.path.join(BASE, 'lead/next_re_20261117_r14')
BAK = os.path.join(BASE, 'R17_LEAD_BASELINE')
COMMON = os.path.join(GATE, 'R14_COMMON.md')
LEDGER = os.path.join(BASE, 'lead/GOAL_THREE_TARGETS_20261018.md')
LOCK = os.path.join(BASE, 'lead/LEAD_LOCK')
BOARD = os.path.join(GATE, 'STATUS_BOARD.md')
ARCHIVE = os.path.join(GATE, 'BOARD_ARCHIVE.md')
CHECK = os.path.join(GATE, 'check_disc.py')
TAG = 'R469_' + time.strftime('%Y%m%dT%H%M%S')


def rd(p):
    with open(p, 'rb') as f:
        return f.read()


def sha(d):
    return hashlib.sha256(d).hexdigest()


def backup(path, label):
    name = os.path.basename(path) + '.' + TAG + '.' + label + '.wx.bak'
    dst = os.path.join(BAK, name)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(rd(path))
    print('BACKUP', dst, sha(rd(dst)))
    return dst


def assert_old(path, data, cr, label):
    now = rd(path)
    assert sha(now) == sha(data), 'old sha mismatch ' + label
    assert now.count(b'\r') == cr, 'old CR mismatch ' + label
    print('OLD_OK', label, 'sha', sha(now), 'CR', now.count(b'\r'))


def atomic_write(path, data):
    tmp = path + '.tmp_r469'
    with open(tmp, 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    back = rd(path)
    assert back == data, 'readback mismatch ' + path
    print('WROTE', path, 'bytes', len(back), 'sha', sha(back), 'CR', back.count(b'\r'))


section = '''## 2.757 R17 第 469 轮静态与门禁治理补记
- 静态主攻：0x7E1298 KERNEL32.dll!HeapCreate IAT 唯一调用点 0x7CF6C2 逐点定性闭合：import 描述符 + INT 严格证明 idx114/INT 0x79459C/hint 411；裸锚 ff1598127e00 全镜像 1 处，三参 dwMaximumSize=0/dwInitialSize=0x1000/flOptions=eax 来自 sete al 集合 {0,1}，EAX 首次写回全局 0xB78B9C，入口 0x7CF64C、ret 0x7CF6E8、函数内 E8=4/FF=2、下游分配调用 0，判 H1；运行期句柄与全局槽消费者不可判定。
- 门禁次优先：检查卡 B 推翻卡面前提，C16_UNPINNED_MAX=2，新增单节不重钉时 rc=0/FAIL=0/unpinned=1 不 FAIL；重钉是治理选择而非门禁硬约束。最小显式重钉只加 C16_FLOORS 757 键与重钉 SHA256，既有节一个未降；V1 成立。
- 子代理与复算：任务 2550 HY4-free 请80/权威14轮、2551 请80/权威23轮，均 succeeded/OVERTIME 否。主会话规则 D 复算 _r469/main_recompute_final.txt 34/34 PASS；四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 判据；未启动 gamemd.exe、未整段 detail、无孤儿。
'''
sec_bytes = section.encode('utf-8').rstrip(b'\n')
floor757 = len(sec_bytes)
print('FLOOR757', floor757)

ledger_sec = '''## §1803 R17 第 469 轮台账补记
- 静态：0x7E1298 KERNEL32.dll!HeapCreate IAT 唯一调用点 0x7CF6C2 闭合，裸锚 1 处，三参中 flOptions 为 sete al 集合 {0,1}，EAX 写回全局 0xB78B9C；判 H1（单一堆初始化），运行期句柄值静态不可判定。主会话复算 34/34 PASS。
- 门禁治理：C16 新增 757 节最小重钉可行性 V1；卡面前提被反控推翻——C16_UNPINNED_MAX=2，单节未钉不 FAIL；只加 floor + 重钉 sha 为正控，既有节一个未降，门禁 rc=0/FAIL=0/unpinned=0。
- 产物：_r469/cardA_summary.md、cardA_evidence.txt、cardB_summary.md、cardB_evidence.txt、main_recompute_final.py、main_recompute_final.txt。
'''
lock_sec = '''## ADF · R17 第 469 轮（2026-12-07）· HeapCreate 唯一调用点 H1 与 C16 单节重钉 V1
- 2550 HY4-free 请80/权威14轮、2551 请80/权威23轮，均 succeeded/OVERTIME 否；分别交付 _r469/cardA_* 与 cardB_*.
- 静态：0x7E1298=KERNEL32.dll!HeapCreate，裸锚 1 处 @0x7CF6C2，写回全局 0xB78B9C，入口 0x7CF64C/ret 0x7CF6E8，函数内无下游分配调用，判 H1。
- 门禁：C16_UNPINNED_MAX=2，单节未钉不 FAIL；最小显式重钉只加 757 floor 与 sha，V1 成立；主会话复算 34/34 PASS。
- 四件套 wx 备份+sha/CR 断言；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 判据；未动态、无孤儿。
'''
board_sec = '''## R17 第 469 轮（2026-12-07）
- 静态主攻：0x7E1298 HeapCreate 唯一调用点 0x7CF6C2 判 H1；裸锚 1、写回 0xB78B9C，运行期参数不可判定；主会话复算 34/34 PASS。
- 门禁次优先：C16 757 节最小重钉 V1；C16_UNPINNED_MAX=2，单节未钉不 FAIL；反控/正控均 rc=0/FAIL=0。
- 任务 2550/2551 HY4-free 请80/权威14、23轮，无 OVERTIME；四件套 wx 备份+sha/CR 断言；未改 EXE/门禁判据、未动态、无孤儿。
'''

# Pre-read and pin all originals before any write.
orig_common, orig_ledger, orig_lock, orig_board, orig_archive, orig_check = [
    rd(p) for p in (COMMON, LEDGER, LOCK, BOARD, ARCHIVE, CHECK)
]
for p, data, cr, label in (
    (COMMON, orig_common, 1081, 'common'), (LEDGER, orig_ledger, 337, 'ledger'),
    (LOCK, orig_lock, 137, 'lock'), (BOARD, orig_board, 0, 'board'),
    (ARCHIVE, orig_archive, 2952, 'archive'), (CHECK, orig_check, 0, 'check'),
):
    assert_old(p, data, cr, label)

# Board needs archive-first when >=260 lines.
blines = orig_board.count(b'\n')
if blines >= 260:
    parts = re.split(br'(?=^## )', orig_board, flags=re.M)
    assert len(parts) > 3 and parts[0] == b'', 'unexpected board section layout'
    move = b''.join(parts[1:3])
    remain = b''.join(parts[3:]) + board_sec.encode('utf-8')
    backup(BOARD, 'pre_archive_r469')
    backup(ARCHIVE, 'pre_archive_r469')
    assert_old(BOARD, orig_board, 0, 'board before archive')
    assert_old(ARCHIVE, orig_archive, 2952, 'archive before archive')
    atomic_write(ARCHIVE, orig_archive.rstrip(b'\n') + b'\n\n' + move.rstrip(b'\n') + b'\n')
    atomic_write(BOARD, remain.rstrip(b'\n') + b'\n')
    print('ARCHIVED first 2 sections; board lines now', open(BOARD, 'rb').read().count(b'\n'))
else:
    atomic_write(BOARD, orig_board.rstrip(b'\n') + b'\n\n' + board_sec.encode('utf-8').rstrip(b'\n') + b'\n')

# Append three text files with LF only.
for path, data, addition in (
    (COMMON, orig_common, section), (LEDGER, orig_ledger, ledger_sec), (LOCK, orig_lock, lock_sec)
):
    atomic_write(path, data.rstrip(b'\n') + b'\n\n' + addition.encode('utf-8').rstrip(b'\n') + b'\n')

# Re-pin C16_FLOORS for section 757; only one new key and the sha constant change.
m = re.search(rb'C16_FLOORS = \{\n(.*?)\n\}', orig_check, re.S)
assert m, 'C16_FLOORS block not found'
entries = re.findall(rb'(\d+):\s*(\d+),', m.group(1))
table = {int(k): int(v) for k, v in entries}
old_sha = hashlib.sha256('\n'.join('%d:%d' % (k, table[k]) for k in sorted(table)).encode()).hexdigest()
assert old_sha == 'bacfb6d93802284c4192803e48e9a6e7c2b641d3ad0bbd0f00fa7bc09f49dfc7', old_sha
assert 757 not in table
table[757] = floor757
new_sha = hashlib.sha256('\n'.join('%d:%d' % (k, table[k]) for k in sorted(table)).encode()).hexdigest()
print('OLD_TABLE_SHA', old_sha, 'NEW_TABLE_SHA', new_sha, 'keys', len(table))
new_check = orig_check.replace(b'    756: 1886,\n}', b'    756: 1886,\n    757: ' + str(floor757).encode() + b',\n}', 1)
assert new_check != orig_check, 'floor insertion failed'
new_check = new_check.replace(
    b"C16_FLOORS_SHA256 = 'bacfb6d93802284c4192803e48e9a6e7c2b641d3ad0bbd0f00fa7bc09f49dfc7'",
    b"C16_FLOORS_SHA256 = '" + new_sha.encode() + b"'", 1)
assert new_sha.encode() in new_check, 'sha replacement failed'
backup(CHECK, 'r469_repin')
assert_old(CHECK, orig_check, 0, 'check before re-pin')
atomic_write(CHECK, new_check)

# Gate regression from the gate directory, exactly as prior rounds.
p = subprocess.run(['python3', 'check_disc.py'], cwd=GATE, stdout=subprocess.PIPE,
                   stderr=subprocess.STDOUT, timeout=120)
out = p.stdout
with open(os.path.join(BASE, '_r469', 'gate_final.out'), 'wb') as f:
    f.write(out)
print('GATE rc', p.returncode, 'FAILcount', out.count(b'FAIL'))
print('GATE tail', out[-1500:].decode('utf-8', 'replace'))
assert p.returncode == 0, 'gate regression failed'

# Final CR/line assertions.
for path, cr in ((COMMON, 1081), (LEDGER, 337), (LOCK, 137), (BOARD, 0), (ARCHIVE, 2952), (CHECK, 0)):
    b = rd(path)
    assert b.count(b'\r') == cr, 'final CR mismatch ' + path
    print('FINAL_OK', os.path.basename(path), 'bytes', len(b), 'CR', b.count(b'\r'), 'LF', b.count(b'\n'))
assert rd(BOARD).count(b'\n') <= 300, 'board over 300 lines'
print('ALL_DONE')
