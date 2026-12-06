# -*- coding: utf-8 -*-
"""R225 W7: fix one inaccurate line-count claim in the new BOARD section."""
import hashlib
P = '/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/STATUS_BOARD.md'
OLD = '（开局 **250 行 < 260** ⇒ **未归档**；追加后 329 行前先核）'.encode('utf-8')
NEW = '（开局 **250 行 < 260** ⇒ **未归档**；追加后 **268 行**，仍在 300 行上限内，下轮开局须先归档最早 2 段）'.encode('utf-8')
b = open(P, 'rb').read()
print('old CR:', b.count(b'\r'), 'occurrences:', b.count(OLD))
assert b.count(b'\r') == 0
assert b.count(OLD) == 1, b.count(OLD)
nb = b.replace(OLD, NEW)
open(P, 'wb').write(nb)
v = open(P, 'rb').read()
print('bytes %d -> %d ; lines %d ; CR %d ; occ(new)=%d' % (len(b), len(v), v.count(b'\n'), v.count(b'\r'), v.count(NEW)))
print('sha:', hashlib.sha256(v).hexdigest())
