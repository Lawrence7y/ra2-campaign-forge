"""R242 w2: archive the first two STATUS_BOARD sections into BOARD_ARCHIVE, preserving CR counts."""
import sys, hashlib, os, time
BASE = '/home/t628/projects/ra2-campaign-forge'
BOARD = BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md'
ARCH = BASE + '/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BK = BASE + '/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')

def raw(p): return open(p, 'rb').read()
def st(p):
    b = raw(p); return dict(bytes=len(b), cr=b.count(b'\r'), lf=b.count(b'\n'),
                             sha=hashlib.sha256(b).hexdigest())

def backup(p, tag):
    d = os.path.join(BK, os.path.basename(p) + '.before_r242_%s_%s.bak' % (tag, STAMP))
    fd = os.open(d, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f: f.write(raw(p))
    return d

b0 = st(BOARD); a0 = st(ARCH)
assert b0['cr'] == 0, 'board CR %d' % b0['cr']
assert a0['cr'] == 2952, 'archive CR %d' % a0['cr']
print('pre  BOARD %d bytes %d lines CR=%d sha=%s' % (b0['bytes'], b0['lf'], b0['cr'], b0['sha'][:16]))
print('pre  ARCHIVE %d bytes %d lines CR=%d sha=%s' % (a0['bytes'], a0['lf'], a0['cr'], a0['sha'][:16]))
backup(BOARD, 'archive'); backup(ARCH, 'archive')

raw_b = raw(BOARD)
lines = raw_b.decode('utf-8').split('\n')
# find heading line indices (0-based) for '## '
heads = [i for i, L in enumerate(lines) if L.startswith('## ')]
assert len(heads) >= 3, heads
cut = heads[2]                       # first two sections are lines[:cut]
# compute the byte offset of line `cut` inside the original bytes (do not re-join)
moved_b = b'\n'.join(raw_b.split(b'\n')[:cut]) + b'\n'
rest_b = raw_b[len(moved_b):]
moved = lines[:cut]
rest = lines[cut:]

def wbytes(p, b):
    open(p, 'wb').write(b)
assert any('第 235 轮' in L for L in moved) and any('第 236 轮' in L for L in moved)
assert not any('第 236 轮' in L for L in rest)
moved_txt = moved_b.decode('utf-8')
assert '\r' not in moved_txt
assert moved_b + rest_b == raw_b, 'byte split must be exhaustive'

# append to archive (LF-only inside; CR count must stay 2952)
open(ARCH, 'ab').write(moved_b)
open(BOARD, 'wb').write(rest_b)

a1 = st(ARCH); b1 = st(BOARD)
assert a1['cr'] == 2952, 'archive CR changed: %d' % a1['cr']
assert a1['bytes'] == a0['bytes'] + len(moved_b), 'archive byte delta'
assert b1['cr'] == 0, 'board CR changed'
assert b1['bytes'] == b0['bytes'] - len(moved_b), 'board byte delta'
assert raw(ARCH).endswith(moved_txt.encode('utf-8')), 'archive tail'
print('moved %d lines (R235+R236)' % len(moved))
print('post BOARD %d bytes %d lines CR=%d sha=%s' % (b1['bytes'], b1['lf'], b1['cr'], b1['sha'][:16]))
print('post ARCHIVE %d bytes %d lines CR=%d sha=%s' % (a1['bytes'], a1['lf'], a1['cr'], a1['sha'][:16]))
