"""R228 w1: board archive trim + four-section append under write discipline.

Rules: wx-exclusive backup -> assert old sha256 + CR -> single write -> read back.
STATUS_BOARD must stay CR=0 and <= 300 lines; BOARD_ARCHIVE keeps CR=2952.
"""
import hashlib
import os
import time

BASE = '/home/t628/projects/ra2-campaign-forge'
D = BASE + '/lead/next_re_20261117_r14'
BASELINE = D + '/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def backup(path, name, old, old_sha):
    bak = os.path.join(BASELINE, '%s.before_r228_%s.bak' % (name, STAMP))
    fd = os.open(bak, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    try:
        os.write(fd, old)
    finally:
        os.close(fd)
    assert sha(open(bak, 'rb').read()) == old_sha, 'backup mismatch ' + name
    return bak


# ---------- step 1: archive the two earliest board sections ----------
board = D + '/STATUS_BOARD.md'
arch = D + '/BOARD_ARCHIVE.md'
b = open(board, 'rb').read()
b_sha = sha(b)
assert b.count(b'\r') == 0, 'board must stay LF-only'
lines = b.split(b'\n')
assert len(lines) == 269 and lines[-1] == b'', (len(lines), lines[-1][:20])
body = lines[:-1]                      # 268 real lines
assert body[0].startswith(b'## '), body[0][:40]
assert body[13].startswith(b'## '), body[13][:40]
assert body[27].startswith(b'## '), body[27][:40]
cut = 27                               # archive original lines 1..27 (two sections)
assert body[cut].startswith(b'## '), body[cut][:40]
moved = b'\n'.join(body[:cut]) + b'\n'
kept = b'\n'.join(body[cut:]) + b'\n'
assert moved + kept == b, 'split must be byte-exact'

a = open(arch, 'rb').read()
a_sha = sha(a)
assert a.count(b'\r') == 2952, a.count(b'\r')
bak_a = backup(arch, 'BOARD_ARCHIVE', a, a_sha)
bak_b = backup(board, 'STATUS_BOARD', b, b_sha)

new_arch = a + moved
with open(arch, 'wb') as f:
    f.write(new_arch)
back = open(arch, 'rb').read()
assert sha(back) == sha(new_arch)
assert back.count(b'\r') == 2952, back.count(b'\r')
assert len(back) == len(a) + len(moved)

with open(board, 'wb') as f:
    f.write(kept)
back = open(board, 'rb').read()
assert sha(back) == sha(kept)
assert back.count(b'\r') == 0
assert back.count(b'\n') == cut and cut * 0 == 0
print('arch: %d -> %d B, CR=2952, LF %d -> %d' % (len(a), len(new_arch), a.count(b'\n'), back.count(b'\n')))
print('board trimmed: 268 -> %d lines (moved %d lines / %d B)' % (back.count(b'\n'), len(moved), len(moved)))
print('   backups: %s | %s' % (os.path.basename(bak_a), os.path.basename(bak_b)))
