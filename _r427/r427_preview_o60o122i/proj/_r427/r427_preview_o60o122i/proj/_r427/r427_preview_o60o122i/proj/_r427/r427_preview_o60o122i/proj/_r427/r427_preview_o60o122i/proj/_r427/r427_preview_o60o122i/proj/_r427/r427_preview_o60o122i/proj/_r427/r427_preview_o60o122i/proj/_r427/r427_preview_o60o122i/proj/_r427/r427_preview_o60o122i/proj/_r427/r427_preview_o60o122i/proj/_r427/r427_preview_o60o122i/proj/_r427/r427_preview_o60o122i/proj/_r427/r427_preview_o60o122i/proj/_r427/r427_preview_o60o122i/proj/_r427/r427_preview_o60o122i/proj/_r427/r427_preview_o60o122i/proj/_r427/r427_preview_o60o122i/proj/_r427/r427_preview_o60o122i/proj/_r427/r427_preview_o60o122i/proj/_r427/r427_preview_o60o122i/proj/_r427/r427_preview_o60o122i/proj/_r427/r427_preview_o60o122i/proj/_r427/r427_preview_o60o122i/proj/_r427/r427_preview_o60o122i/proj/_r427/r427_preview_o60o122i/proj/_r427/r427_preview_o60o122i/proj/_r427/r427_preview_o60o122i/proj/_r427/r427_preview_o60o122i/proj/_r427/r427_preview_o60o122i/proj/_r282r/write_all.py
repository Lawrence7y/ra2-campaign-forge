# -*- coding: utf-8 -*-
"""R282 four-piece writer with exclusive backup, sha+CR assertion, single write, readback verify."""
import hashlib, os, sys, time

BASE = '/home/t628/projects/ra2-campaign-forge'
BK   = os.path.join(BASE, 'lead/next_re_20261117_r14/R17_LEAD_BASELINE')
TAG  = time.strftime('%Y%m%d_%H%M%S')

def sha(b): return hashlib.sha256(b).hexdigest()

def backup(path, tag):
    b = open(path, 'rb').read()
    dst = os.path.join(BK, '%s.before_r282_%s_%s.bak' % (os.path.basename(path), tag, TAG))
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)   # wx / exclusive
    with os.fdopen(fd, 'wb') as f:
        f.write(b)
    return dst, b

def append_verified(path, expect_sha16, expect_cr, chunk):
    dst, old = backup(path, 'r282')
    assert sha(old)[:16] == expect_sha16, 'SHA MISMATCH %s %s != %s' % (path, sha(old)[:16], expect_sha16)
    assert old.count(b'\r') == expect_cr, 'CR MISMATCH %s %d != %d' % (path, old.count(b'\r'), expect_cr)
    assert b'\r' not in chunk.encode('utf-8'), 'chunk has CR'
    if not old.endswith(b'\n'):
        raise SystemExit('file does not end with LF: ' + path)
    new = old + chunk.encode('utf-8')
    with open(path, 'wb') as f:
        f.write(new)
    back = open(path, 'rb').read()
    assert back == new, 'READBACK MISMATCH ' + path
    assert back.count(b'\r') == expect_cr, 'CR DRIFT ' + path
    return dict(path=path, backup=dst, old_sha=sha(old), new_sha=sha(back),
                old_bytes=len(old), new_bytes=len(back),
                old_lf=old.count(b'\n'), new_lf=back.count(b'\n'), cr=back.count(b'\r'))

R14 = open(os.path.join(BASE, '_r282r/s14.txt'), encoding='utf-8').read()
GOAL = open(os.path.join(BASE, '_r282r/s1396.txt'), encoding='utf-8').read()
LOCK = open(os.path.join(BASE, '_r282r/sSA.txt'), encoding='utf-8').read()
BRD = open(os.path.join(BASE, '_r282r/sbrd.txt'), encoding='utf-8').read()

jobs = [
    (os.path.join(BASE, 'lead/next_re_20261117_r14/R14_COMMON.md'), '7b4047317289e48c', 1081, R14),
    (os.path.join(BASE, 'lead/GOAL_THREE_TARGETS_20261018.md'),       '4e19d9eceb61715c', 337, GOAL),
    (os.path.join(BASE, 'lead/LEAD_LOCK'),                            '9821ce4063f39740', 137, LOCK),
    (os.path.join(BASE, 'lead/next_re_20261117_r14/STATUS_BOARD.md'), '453090d7d73e54d1', 0, BRD),
]

if len(sys.argv) > 1 and sys.argv[1] == 'dry':
    for p, s16, cr, ch in jobs:
        b = open(p, 'rb').read()
        ok = sha(b)[:16] == s16 and b.count(b'\r') == cr and b'\r' not in ch.encode()
        print('DRY %-22s ok=%s chunk_lines=%d' % (os.path.basename(p), ok, ch.count('\n')))
    sys.exit(0)

res = []
for p, s16, cr, ch in jobs:
    res.append(append_verified(p, s16, cr, ch))
for r in res:
    print('WROTE %-40s bytes %d->%d lf %d->%d cr=%d sha %s->%s' % (
        os.path.basename(r['path']), r['old_bytes'], r['new_bytes'], r['old_lf'], r['new_lf'],
        r['cr'], r['old_sha'][:16], r['new_sha'][:16]))
    print('   backup', os.path.basename(r['backup']))
