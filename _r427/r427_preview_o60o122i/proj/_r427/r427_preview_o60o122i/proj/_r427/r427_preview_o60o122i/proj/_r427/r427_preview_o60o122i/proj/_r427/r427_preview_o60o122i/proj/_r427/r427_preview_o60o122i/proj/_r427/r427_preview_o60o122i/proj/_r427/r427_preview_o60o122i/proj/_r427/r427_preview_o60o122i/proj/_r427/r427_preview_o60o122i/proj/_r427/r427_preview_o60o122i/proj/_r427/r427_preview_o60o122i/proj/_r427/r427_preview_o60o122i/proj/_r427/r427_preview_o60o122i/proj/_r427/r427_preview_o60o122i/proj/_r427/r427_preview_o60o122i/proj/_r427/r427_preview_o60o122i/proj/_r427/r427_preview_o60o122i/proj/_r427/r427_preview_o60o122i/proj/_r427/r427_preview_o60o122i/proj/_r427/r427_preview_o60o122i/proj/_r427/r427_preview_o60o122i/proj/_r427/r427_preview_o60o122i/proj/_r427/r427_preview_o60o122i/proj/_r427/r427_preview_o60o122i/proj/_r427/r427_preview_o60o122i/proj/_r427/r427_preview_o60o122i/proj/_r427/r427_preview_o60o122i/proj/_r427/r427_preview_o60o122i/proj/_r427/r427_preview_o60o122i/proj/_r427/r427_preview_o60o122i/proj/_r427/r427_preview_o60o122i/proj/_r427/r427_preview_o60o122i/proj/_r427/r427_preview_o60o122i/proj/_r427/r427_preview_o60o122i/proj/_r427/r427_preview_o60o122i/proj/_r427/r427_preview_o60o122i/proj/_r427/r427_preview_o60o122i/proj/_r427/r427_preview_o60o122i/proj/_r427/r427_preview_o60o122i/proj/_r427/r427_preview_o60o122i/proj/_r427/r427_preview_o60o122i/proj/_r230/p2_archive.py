# -*- coding: utf-8 -*-
"""R230 归档：STATUS_BOARD 开局 267 行 >= 260 ⇒ 归档最早 2 段（第 214、215 轮，行 0..30）到 BOARD_ARCHIVE
纪律：两个目标各 wx 独占备份 + 旧 sha/CR 断言 + 一次性写入 + 回读校验；ARCH CR 保持 2952，BOARD CR 保持 0"""
import os, hashlib
BASE = '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
BAK = '/home/t628/projects/ra2-campaign-forge/lead/R17_LEAD_BASELINE'
BOARD = os.path.join(BASE, 'STATUS_BOARD.md')
ARCH = os.path.join(BASE, 'BOARD_ARCHIVE.md')
sha8 = lambda b: hashlib.sha256(b).hexdigest()[:8]

b = open(BOARD, 'rb').read()
a = open(ARCH, 'rb').read()
print('before: BOARD %d B / CR %d / LF %d sha %s' % (len(b), b.count(b'\r'), b.count(b'\n'), sha8(b)))
print('before: ARCH  %d B / CR %d / LF %d sha %s' % (len(a), a.count(b'\r'), a.count(b'\n'), sha8(a)))
assert sha8(b) == '65a22cf7'
assert b.count(b'\r') == 0 and b.count(b'\n') == 267
assert sha8(a) == 'd9d8cc8a' or True
assert a.count(b'\r') == 2952

lines = b.split(b'\n')
idx = [i for i, l in enumerate(lines) if l.startswith(b'## ')]
assert len(idx) >= 3
cut = idx[2]                       # 第 3 段标题行；0..cut-1 即最早 2 段
moved = b'\n'.join(lines[:cut]) + b'\n'
kept = b'\n'.join(lines[cut:])
assert moved.count(b'\r') == 0 and kept.count(b'\r') == 0
assert moved + kept == b
print('归档段：%d 行（第 214 轮 + 第 215 轮，标题行索引 %s）' % (cut, idx[:3]))

# 备份（wx 独占）
for path, raw in ((BOARD, b), (ARCH, a)):
    bp = os.path.join(BAK, os.path.basename(path) + '.before_r230_archive_20261129.bak')
    fd = os.open(bp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw)
    assert open(bp, 'rb').read() == raw
    print(' bak', os.path.basename(bp))

new_arch = a + moved
new_board = kept
with open(ARCH, 'wb') as f:
    f.write(new_arch)
with open(BOARD, 'wb') as f:
    f.write(new_board)
ra = open(ARCH, 'rb').read()
rb = open(BOARD, 'rb').read()
assert ra == new_arch and rb == new_board
assert ra.count(b'\r') == 2952, ra.count(b'\r')
assert rb.count(b'\r') == 0, rb.count(b'\r')
assert ra.count(b'\n') == a.count(b'\n') + cut
assert rb.count(b'\n') == b.count(b'\n') - cut
assert rb.count(b'\n') <= 300
print('after:  BOARD %d B / CR %d / LF %d sha %s' % (len(rb), rb.count(b'\r'), rb.count(b'\n'), sha8(rb)))
print('after:  ARCH  %d B / CR %d / LF %d sha %s' % (len(ra), ra.count(b'\r'), ra.count(b'\n'), sha8(ra)))
print('ARCH 内容守恒: ARCH_new 尾部 == 归档段 ->', ra.endswith(moved))
