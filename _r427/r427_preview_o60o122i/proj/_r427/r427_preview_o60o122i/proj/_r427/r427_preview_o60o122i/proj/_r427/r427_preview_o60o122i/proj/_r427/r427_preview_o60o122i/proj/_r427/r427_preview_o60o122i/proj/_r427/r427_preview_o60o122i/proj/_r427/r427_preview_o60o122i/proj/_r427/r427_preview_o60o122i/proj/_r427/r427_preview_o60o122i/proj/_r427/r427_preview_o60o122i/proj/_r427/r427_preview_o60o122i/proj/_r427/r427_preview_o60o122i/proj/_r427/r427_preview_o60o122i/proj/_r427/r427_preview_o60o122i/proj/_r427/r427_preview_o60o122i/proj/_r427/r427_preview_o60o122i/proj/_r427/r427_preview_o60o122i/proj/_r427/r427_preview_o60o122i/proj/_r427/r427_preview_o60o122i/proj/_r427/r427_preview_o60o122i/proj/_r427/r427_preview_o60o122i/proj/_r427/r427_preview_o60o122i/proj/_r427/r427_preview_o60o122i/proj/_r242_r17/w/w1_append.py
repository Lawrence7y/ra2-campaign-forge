"""R242 w1: append the four deliverables with wx-exclusive backup + sha256/CR assertions."""
import hashlib, os, sys, time

BASE = '/home/t628/projects/ra2-campaign-forge'
R14 = BASE + '/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL = BASE + '/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = BASE + '/lead/LEAD_LOCK'
BOARD = BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md'
BK = BASE + '/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')

def sha(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()

def stats(p):
    b = open(p, 'rb').read()
    return dict(bytes=len(b), cr=b.count(b'\r'), lf=b.count(b'\n'), sha=hashlib.sha256(b).hexdigest())

def assert_state(p, want_cr, want_bytes=None, want_sha=None, tag=''):
    s = stats(p)
    assert s['cr'] == want_cr, '%s CR %d != %d' % (tag, s['cr'], want_cr)
    if want_bytes is not None:
        assert s['bytes'] == want_bytes, '%s bytes %d != %d' % (tag, s['bytes'], want_bytes)
    if want_sha is not None:
        assert s['sha'] == want_sha, '%s sha %s != %s' % (tag, s['sha'][:16], want_sha[:16])
    return s

def backup(p, tag):
    d = os.path.join(BK, os.path.basename(p) + '.before_r242_%s_%s.bak' % (tag, STAMP))
    fd = os.open(d, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)   # wx exclusive
    with os.fdopen(fd, 'wb') as f:
        f.write(open(p, 'rb').read())
    return d

def append(p, text, want_cr):
    pre = stats(p)
    assert pre['cr'] == want_cr, 'pre CR %d != %d for %s' % (pre['cr'], want_cr, p)
    bak = backup(p, 'append')
    assert sha(bak) == pre['sha'], 'backup mismatch'
    with open(p, 'ab') as f:
        f.write(text.encode('utf-8'))
    post = stats(p)
    assert post['cr'] == want_cr, 'post CR %d != %d' % (post['cr'], want_cr)
    assert post['bytes'] == pre['bytes'] + len(text.encode('utf-8')), 'byte delta mismatch'
    back = open(p, 'rb').read()
    assert back.endswith(text.encode('utf-8')), 'tail mismatch'
    return pre, post, bak

def write_verify(p):
    s = stats(p)
    print('  %-70s bytes=%d CR=%d LF=%d sha=%s' % (os.path.basename(p), s['bytes'], s['cr'], s['lf'], s['sha'][:16]))
    return s
