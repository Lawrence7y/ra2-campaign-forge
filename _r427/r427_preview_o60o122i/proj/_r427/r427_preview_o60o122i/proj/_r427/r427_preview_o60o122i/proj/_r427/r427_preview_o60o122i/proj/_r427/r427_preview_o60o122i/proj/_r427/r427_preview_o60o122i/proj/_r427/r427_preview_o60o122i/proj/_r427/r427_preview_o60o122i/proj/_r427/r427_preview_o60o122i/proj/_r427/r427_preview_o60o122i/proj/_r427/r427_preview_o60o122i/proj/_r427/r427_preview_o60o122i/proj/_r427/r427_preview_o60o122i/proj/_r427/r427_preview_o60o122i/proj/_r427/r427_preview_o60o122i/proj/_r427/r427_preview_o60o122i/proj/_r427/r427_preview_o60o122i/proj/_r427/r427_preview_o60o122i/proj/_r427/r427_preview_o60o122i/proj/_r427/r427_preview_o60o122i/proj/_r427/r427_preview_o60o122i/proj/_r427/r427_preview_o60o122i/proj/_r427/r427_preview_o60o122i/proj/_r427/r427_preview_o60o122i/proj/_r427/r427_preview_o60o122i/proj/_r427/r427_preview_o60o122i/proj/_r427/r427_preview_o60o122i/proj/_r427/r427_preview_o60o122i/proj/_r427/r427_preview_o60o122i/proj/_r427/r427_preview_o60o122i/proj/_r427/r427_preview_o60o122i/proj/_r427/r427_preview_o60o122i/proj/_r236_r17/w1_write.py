"""R235 write discipline: exclusive wx backup -> assert old sha256 & CR -> single write -> read-back."""
import hashlib, os, sys, shutil, time, re

BASE = '/home/t628/projects/ra2-campaign-forge'
BKD = BASE + '/lead/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')

FILES = [
    (BASE + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081, 0, BASE + '/_r236_r17/sec_r14.md'),
    (BASE + '/lead/GOAL_THREE_TARGETS_20261018.md', 337, 0, BASE + '/_r236_r17/goal_sec.md'),
    (BASE + '/lead/LEAD_LOCK', 137, 0, BASE + '/_r236_r17/lock_sec.md'),
    (BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0, 0, BASE + '/_r236_r17/board_sec.md'),
]
ARCH = BASE + '/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
ARCH_CR = 2952
DRY = '--apply' not in sys.argv

def sha(b):
    return hashlib.sha256(b).hexdigest()

def backup(path, tag):
    os.makedirs(BKD, exist_ok=True)
    dst = '%s/%s.before_r236_%s_%s.bak' % (BKD, os.path.basename(path), tag, STAMP)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(open(path, 'rb').read())
    return dst

# ---------- step 1: archive the first two STATUS_BOARD sections ----------
board = open(BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 'rb').read()
arch = open(ARCH, 'rb').read()
assert board.count(b'\r') == 0, 'board must be all LF'
assert arch.count(b'\r') == ARCH_CR, 'archive CR must be %d, got %d' % (ARCH_CR, arch.count(b'\r'))
idx = [m.start() for m in re.finditer(rb'\n## ', board)]
assert len(idx) >= 3, 'need >=3 sections, got %d' % len(idx)
cut = idx[1] + 1           # start of the 3rd section
moved, kept = board[:cut], board[cut:]
print('board lines=%d  sections=%d  archiving bytes=%d (lines=%d)  keeping lines=%d'
      % (board.count(b'\n'), len(idx), len(moved), moved.count(b'\n'), kept.count(b'\n')))
assert moved.count(b'\r') == 0 and kept.count(b'\r') == 0
assert b'\n## ' in kept

# ---------- step 2: four files ----------
plan = []
for path, cr_exp, _, secf in FILES:
    old = open(path, 'rb').read()
    if path.endswith('STATUS_BOARD.md'):
        old = kept            # the board is written after the archive step
    sec = open(secf, 'rb').read()
    assert sec.count(b'\r') == 0, '%s section has CR' % path
    new = old + sec
    plan.append((path, old, new, cr_exp))
    print('%-58s old_sha=%s cr=%d lines=%d -> new cr=%d lines=%d'
          % (os.path.basename(path), sha(old)[:16], old.count(b'\r'), old.count(b'\n'),
             new.count(b'\r'), new.count(b'\n')))

print('DRY' if DRY else 'APPLY')
if DRY:
    for path, old, new, cr in plan:
        print('  would write %-58s +%d bytes' % (os.path.basename(path), len(new) - len(old)))
    sys.exit(0)

# archive first (its own backup + assertion), so the board can be written after
assert sha(open(ARCH, 'rb').read()) == sha(arch), 'concurrent change on archive'
bank = backup(ARCH, 'r236')
with open(ARCH, 'wb') as f:
    f.write(arch + moved)
assert open(ARCH, 'rb').read() == arch + moved
assert open(ARCH, 'rb').read().count(b'\r') == ARCH_CR
print('OK %-58s cr=%d lines=%d bak=%s' % (os.path.basename(ARCH),
      open(ARCH,'rb').read().count(b'\r'), open(ARCH,'rb').read().count(b'\n'), os.path.basename(bank)))

for path, old, new, cr in plan:
    assert sha(open(path, 'rb').read()) == sha(old), 'concurrent change on %s' % path
    b = backup(path, 'r236')
    # one-shot write
    with open(path, 'wb') as f:
        f.write(new)
    back = open(path, 'rb').read()
    assert back == new, 'read-back mismatch on %s' % path
    exp = cr
    assert back.count(b'\r') == exp, '%s CR %d != %d' % (path, back.count(b'\r'), exp)
    print('OK %-58s cr=%d lines=%d sha=%s bak=%s'
          % (os.path.basename(path), back.count(b'\r'), back.count(b'\n'), sha(back)[:16], os.path.basename(b)))

# ---------- step 3: board after archive ----------
b2 = open(BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 'rb').read()
assert b2.count(b'\r') == 0
print()
print('STATUS_BOARD final lines=%d (must be <=300)' % b2.count(b'\n'))
assert b2.count(b'\n') <= 300
