# -*- coding: utf-8 -*-
"""R276: STATUS_BOARD 追加 R276 段（全 LF，CR 保持 0，总行数 <= 300）。"""
import os, re, time, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
SB = ROOT + '/lead/next_re_20261117_r14/STATUS_BOARD.md'
BA = ROOT + '/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BASE = ROOT + '/R17_LEAD_BASELINE'
fails = []


def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c:
        fails.append(n)


old = open(SB, 'rb').read()
arc = open(BA, 'rb').read()
ck('B0 CR=0', old.count(b'\r') == 0, old.count(b'\r'))
ck('B0b 归档 CR=2952', arc.count(b'\r') == 2952, arc.count(b'\r'))
lines = old.decode('utf-8').count('\n')
ck('B1 行数 222', lines == 222, lines)
print('当前行数', lines, '阈值 260 ->', '需归档' if lines >= 260 else '不需归档')
SEC = open(ROOT + '/_r276/board_r276.md', encoding='utf-8').read()
ck('B1b 段落无 CR', '\r' not in SEC)
ck('B1c 段落无反引号', '`' not in SEC)
newtxt = old.decode('utf-8').rstrip('\n') + '\n\n' + SEC.rstrip('\n') + '\n'
newb = newtxt.encode('utf-8')
ck('B2 新 CR=0', newb.count(b'\r') == 0, newb.count(b'\r'))
ck('B3 新行数 <= 300', newb.count(b'\n') <= 300, newb.count(b'\n'))
ck('B3b 只追加（旧内容为前缀）', newb.startswith(old.rstrip(b'\n')))
dst = '%s/STATUS_BOARD.md.before_r276_%s.bak' % (BASE, time.strftime('%Y%m%d_%H%M%S'))
fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
with os.fdopen(fd, 'wb') as f:
    f.write(old)
ck('B4 备份已独占创建', os.path.exists(dst), dst)
if fails:
    print('[ABORT]', fails)
    sys.exit(1)
open(SB, 'wb').write(newb)
chk = open(SB, 'rb').read()
ck('B5 回读 CR=0 且含 R276', chk.count(b'\r') == 0 and '## R276'.encode() in chk,
   (chk.count(b'\r'), chk.count(b'\n')))
print('[OK] STATUS_BOARD %d -> %d 行' % (lines, chk.count(b'\n')))
if fails:
    sys.exit(1)
