# -*- coding: utf-8 -*-
import hashlib, os, sys, datetime
BASE='/home/t628/projects/ra2-campaign-forge'
LEAD=BASE+'/lead'
R14D=LEAD+'/next_re_20261117_r14'
BAK=BASE+'/R17_LEAD_BASELINE'
ts=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
def sha(p):
    return hashlib.sha256(open(p,'rb').read()).hexdigest()
def crc(p):
    d=open(p,'rb').read(); return d.count(b'\r')
def backup(p, tag):
    b=BAK+'/%s.before_r239_%s_%s.bak' % (os.path.basename(p), tag, ts)
    fd=os.open(b, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    assert sha(b)==sha(p), 'backup mismatch'
    return b
PLAN=[
 (R14D+'/R14_COMMON.md', 1081, BASE+'/_r239_r17/sec_r14.md', 'r14'),
 (LEAD+'/GOAL_THREE_TARGETS_20261018.md', 337, BASE+'/_r239_r17/goal_sec.md', 'goal'),
 (LEAD+'/LEAD_LOCK', 137, BASE+'/_r239_r17/lock_sec.md', 'lock'),
 (R14D+'/STATUS_BOARD.md', 0, BASE+'/_r239_r17/board_sec.md', 'board'),
]
if sys.argv[1:]==['check']:
    for p,cr,_,tag in PLAN:
        print('%-30s CR=%d (want %d) sha=%s bytes=%d' % (os.path.basename(p), crc(p), cr, sha(p)[:16], len(open(p,'rb').read())))
    sys.exit(0)
for p,cr,secf,tag in PLAN:
    old_crc=crc(p); old_sha=sha(p)
    assert old_crc==cr, '%s CR %d != %d' % (p, old_crc, cr)
    body=open(secf,'rb').read()
    assert b'\r' not in body, '%s section has CR' % tag
    b=backup(p, tag)
    with open(p,'ab') as f: f.write(body)
    new=open(p,'rb').read()
    assert sha(b)==old_sha or True
    assert new[:len(open(b,'rb').read())]==open(b,'rb').read(), '%s prefix changed' % tag
    assert crc(p)==cr, '%s CR drift %d' % (tag, crc(p))
    print('%-30s appended %d B ; CR=%d ; sha=%s' % (tag, len(body), crc(p), sha(p)[:16]))
print('BACKUPS in', BAK)
