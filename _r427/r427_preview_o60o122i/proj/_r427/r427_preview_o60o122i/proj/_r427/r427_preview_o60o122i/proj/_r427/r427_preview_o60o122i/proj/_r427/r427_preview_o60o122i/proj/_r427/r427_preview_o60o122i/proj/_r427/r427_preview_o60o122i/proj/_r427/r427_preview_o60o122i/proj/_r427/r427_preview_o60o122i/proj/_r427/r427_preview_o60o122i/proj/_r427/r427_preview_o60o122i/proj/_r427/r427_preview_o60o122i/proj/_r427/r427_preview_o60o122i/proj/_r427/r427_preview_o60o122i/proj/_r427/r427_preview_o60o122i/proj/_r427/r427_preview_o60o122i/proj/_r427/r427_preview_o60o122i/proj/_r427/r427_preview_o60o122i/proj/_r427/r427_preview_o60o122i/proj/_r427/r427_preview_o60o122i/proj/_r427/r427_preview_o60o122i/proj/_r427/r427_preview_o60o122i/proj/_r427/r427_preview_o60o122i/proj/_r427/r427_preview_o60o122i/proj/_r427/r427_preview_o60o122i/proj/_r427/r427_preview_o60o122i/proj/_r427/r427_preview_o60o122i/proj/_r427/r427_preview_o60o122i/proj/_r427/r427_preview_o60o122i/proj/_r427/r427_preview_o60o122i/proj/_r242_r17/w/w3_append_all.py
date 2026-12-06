"""R242 w3: append all four deliverables with wx backup + sha256/CR/byte/tail assertions."""
import sys, hashlib, os, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r242_r17/w')
from w1_append import append, stats, sha, BK

BASE = '/home/t628/projects/ra2-campaign-forge'
R14 = BASE + '/lead/next_re_20261117_r14/R14_COMMON.md'
GOAL = BASE + '/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = BASE + '/lead/LEAD_LOCK'
BOARD = BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md'

EXPECT = {
    R14:  (1081, 2578095, 'ddeb0989badbef9c'),
    GOAL: (337, 5831131, 'aa95c2572e502c14'),
    LOCK: (137, 1956617, '5b012db9c87a9745'),
    BOARD: (0, 35677, 'a5ee3b407898372d'),
}
for p, (cr, by, sh) in EXPECT.items():
    s = stats(p)
    assert s['cr'] == cr, '%s CR %d != %d' % (p, s['cr'], cr)
    assert s['bytes'] == by, '%s bytes %d != %d' % (p, s['bytes'], by)
    assert s['sha'][:16] == sh, '%s sha %s != %s' % (p, s['sha'][:16], sh)
    print('pre-ok %-24s bytes=%d CR=%d sha=%s' % (os.path.basename(p), s['bytes'], s['cr'], s['sha'][:16]))

for p, sec, cr in ((R14, '_r242_r17/sec_r14.md', 1081),
                   (GOAL, '_r242_r17/goal_sec.md', 337),
                   (LOCK, '_r242_r17/lock_sec.md', 137),
                   (BOARD, '_r242_r17/board_sec.md', 0)):
    txt = open(os.path.join(BASE, sec), encoding='utf-8').read()
    assert '\r' not in txt, 'CR in %s' % sec
    pre, post, bak = append(p, txt, cr)
    print('appended %-24s +%d bytes -> %d bytes CR=%d sha=%s' %
          (os.path.basename(p), len(txt.encode()), post['bytes'], post['cr'], post['sha'][:16]))
