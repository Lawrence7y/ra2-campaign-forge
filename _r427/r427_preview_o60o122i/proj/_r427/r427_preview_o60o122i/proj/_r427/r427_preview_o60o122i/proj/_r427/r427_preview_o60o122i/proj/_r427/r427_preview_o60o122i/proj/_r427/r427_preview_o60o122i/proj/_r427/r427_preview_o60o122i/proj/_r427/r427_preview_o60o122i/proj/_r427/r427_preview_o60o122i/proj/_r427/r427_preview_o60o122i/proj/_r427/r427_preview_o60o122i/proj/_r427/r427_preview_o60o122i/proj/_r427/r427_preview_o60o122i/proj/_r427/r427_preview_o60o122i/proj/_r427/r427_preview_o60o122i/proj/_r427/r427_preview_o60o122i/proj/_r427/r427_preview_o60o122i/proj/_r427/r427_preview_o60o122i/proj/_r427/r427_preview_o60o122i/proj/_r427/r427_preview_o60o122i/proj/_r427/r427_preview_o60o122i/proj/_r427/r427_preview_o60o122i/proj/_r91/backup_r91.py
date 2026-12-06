#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R91 写盘纪律第 1 步：wx 独占创建唯一备份 + 断言旧 sha256 与 CR。"""
import os, hashlib, time, json, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
LEAD = ROOT + '/lead'
NR = LEAD + '/next_re_20261117_r14'
BAK = NR + '/R17_LEAD_BASELINE'

TARGETS = {
    'R14_COMMON.md':      (NR + '/R14_COMMON.md',      1081),
    'LEAD_LOCK':          (LEAD + '/LEAD_LOCK',         137),
    'STATUS_BOARD.md':    (NR + '/STATUS_BOARD.md',       0),
    'GOAL_THREE_TARGETS': (LEAD + '/GOAL_THREE_TARGETS_20261018.md', 337),
}

stamp = time.strftime('%Y%m%d_%H%M%S')
out = {}
for key, (path, want_cr) in TARGETS.items():
    data = open(path, 'rb').read()
    cr = data.count(b'\r')
    sha = hashlib.sha256(data).hexdigest()
    assert cr == want_cr, '%s CR %d != %d' % (key, cr, want_cr)
    dst = '%s/R91.before_%s_%s.bak' % (BAK, key.replace('.', '_'), stamp)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)  # wx 独占
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    assert open(dst, 'rb').read() == data, 'backup mismatch ' + key
    out[key] = {'path': path, 'sha256': sha, 'cr': cr,
                'bytes': len(data), 'backup': dst}
    print('BACKUP %-20s sha=%s cr=%d bytes=%d' % (key, sha[:16], cr, len(data)))

json.dump(out, open('/home/t628/projects/ra2-campaign-forge/_r91/backups_r91.json', 'w'),
          indent=1, ensure_ascii=False)
print('\n4 backups created, all sha256 + CR asserted.')
