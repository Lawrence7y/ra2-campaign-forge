"""R234 four-piece write with wx-exclusive backups, old-sha assertions, and read-back verify."""
import os, hashlib, sys, time

BASE = '/home/t628/projects/ra2-campaign-forge'
BKD = BASE + '/R17_LEAD_BASELINE'
TS = time.strftime('%Y%m%d_%H%M%S', time.localtime())

FILES = {
    'R14': (BASE + '/lead/next_re_20261117_r14/R14_COMMON.md', 'a07e3bc0c443b6db', 1081, None),
    'GOAL': (BASE + '/lead/GOAL_THREE_TARGETS_20261018.md', '883543dd5cab34e2', 337, None),
    'LOCK': (BASE + '/lead/LEAD_LOCK', 'd9c9967aead650ad', 137, None),
    'BOARD': (BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md', '708e8f3560edd64c', 0, None),
}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def backup(tag, path):
    old = open(path, 'rb').read()
    bk = '%s/%s.before_r234_%s.bak' % (BKD, os.path.basename(path), TS)
    fd = os.open(bk, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(old)
    return old, bk

def write_atomic(path, new_bytes, expect_cr, tag):
    tmp = path + '.r234tmp'
    with open(tmp, 'wb') as f:
        f.write(new_bytes)
    os.replace(tmp, path)
    got = open(path, 'rb').read()
    assert got == new_bytes, 'readback mismatch ' + tag
    cr = got.count(b'\r\n')
    lf = got.count(b'\n')
    assert cr == expect_cr, '%s CR %d != %d' % (tag, cr, expect_cr)
    return len(got), cr, lf, sha(got)

if __name__ == '__main__':
    for tag in ('R14', 'GOAL', 'LOCK', 'BOARD'):
        p, h, cr, _ = FILES[tag]
        old, bk = backup(tag, p)
        assert sha(old)[:16] == h, '%s baseline sha drift' % tag
        assert old.count(b'\r\n') == cr, '%s baseline CR drift' % tag
        print('%-5s backed up -> %s  old_sha=%s CR=%d lf=%d'
              % (tag, os.path.basename(bk), sha(old)[:16], cr, old.count(b'\n')))
