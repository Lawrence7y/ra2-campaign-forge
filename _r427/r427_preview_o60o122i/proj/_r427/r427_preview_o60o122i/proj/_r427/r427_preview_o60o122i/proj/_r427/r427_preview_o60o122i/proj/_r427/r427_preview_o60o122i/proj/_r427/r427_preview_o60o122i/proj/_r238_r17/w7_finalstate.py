"""R238 step 7: pin the FINAL on-disk sizes (the incident note quotes the post-repair size,
which grew again when the note itself was appended)."""
import hashlib, os, re, time
BASE = '/home/t628/projects/ra2-campaign-forge'
BKD = BASE + '/lead/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()
F = {
    'R14': (BASE + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    'GOAL': (BASE + '/lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'LOCK': (BASE + '/lead/LEAD_LOCK', 137),
    'BOARD': (BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
}
cur = {}
for k, (p, cr) in F.items():
    b = open(p, 'rb').read()
    assert b.count(b'\r') == cr, k
    cur[k] = (len(b), b.count(b'\n'), sha(b)[:12])
line = ('**本轮终态（收口实测）.** R14_COMMON %d B / CR 1081；GOAL %d B / CR 337 / 794 节末 §1335；'
        'LEAD_LOCK %d B / CR 137；STATUS_BOARD %d 行 / CR 0；BOARD_ARCHIVE CR 2952；'
        'check_disc.py 0 FAIL（C16_FLOORS 272 节全钉、min margin 0）。\n'
        % (cur['R14'][0], cur['GOAL'][0], cur['LOCK'][0], cur['BOARD'][1]))
for k, (p, cr) in F.items():
    old = open(p, 'rb').read()
    assert old.count(b'\r') == cr
    new = old + line.encode()
    assert new.count(b'\r') == cr
    if k == 'BOARD':
        assert new.count(b'\n') <= 300, new.count(b'\n')
    if k == 'GOAL':
        ids = [int(m.group(1)) for m in re.finditer(rb'^##\s+\xc2\xa7(\d+)', new, re.M)]
        assert ids[-1] == 1335 and len(ids) == 794
    dst = '%s/%s.before_r238_finalstate_%s.bak' % (BKD, os.path.basename(p), STAMP)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(old)
    assert sha(open(p, 'rb').read()) == sha(old)
    with open(p, 'wb') as f:
        f.write(new)
    assert open(p, 'rb').read() == new
    print('OK %-10s %d B CR %d' % (k, len(new), new.count(b'\r')))
