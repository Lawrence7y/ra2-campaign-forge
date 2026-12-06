"""R238 step 1: archive the two oldest STATUS_BOARD sections into BOARD_ARCHIVE.
wx backup -> assert old sha & CR -> one-shot write -> read-back."""
import hashlib, os, re, time
BASE = '/home/t628/projects/ra2-campaign-forge'
BKD = BASE + '/lead/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')
P = BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md'
A = BASE + '/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
def sha(b): return hashlib.sha256(b).hexdigest()
board = open(P, 'rb').read()
arch = open(A, 'rb').read()
assert board.count(b'\r') == 0, 'board CR must be 0'
assert arch.count(b'\r') == 2952, 'archive CR must be 2952'
print('before: board lines %d sha %s ; archive lines %d' % (board.count(b'\n'), sha(board)[:16], arch.count(b'\n')))
idx = [m.start() for m in re.finditer(rb'\n## ', board)]
assert len(idx) >= 3
moved, kept = board[:idx[1] + 1], board[idx[1] + 1:]
assert moved.endswith(b'\n') and kept.startswith(b'## ')
newarch = arch + (b'\n' if not arch.endswith(b'\n') else b'') + moved
assert newarch.count(b'\r') == 2952
assert newarch.startswith(arch)
dst_a = '%s/BOARD_ARCHIVE.md.before_r238_arch_%s.bak' % (BKD, STAMP)
fd = os.open(dst_a, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
with os.fdopen(fd, 'wb') as f: f.write(arch)
with open(A, 'wb') as f: f.write(newarch)
assert open(A, 'rb').read() == newarch
dst_b = '%s/STATUS_BOARD.md.before_r238_arch_%s.bak' % (BKD, STAMP)
fd = os.open(dst_b, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
with os.fdopen(fd, 'wb') as f: f.write(board)
with open(P, 'wb') as f: f.write(kept)
assert open(P, 'rb').read() == kept
print('after : board lines %d sha %s ; archive lines %d CR %d'
      % (kept.count(b'\n'), sha(kept)[:16], newarch.count(b'\n'), newarch.count(b'\r')))
print('OK')
