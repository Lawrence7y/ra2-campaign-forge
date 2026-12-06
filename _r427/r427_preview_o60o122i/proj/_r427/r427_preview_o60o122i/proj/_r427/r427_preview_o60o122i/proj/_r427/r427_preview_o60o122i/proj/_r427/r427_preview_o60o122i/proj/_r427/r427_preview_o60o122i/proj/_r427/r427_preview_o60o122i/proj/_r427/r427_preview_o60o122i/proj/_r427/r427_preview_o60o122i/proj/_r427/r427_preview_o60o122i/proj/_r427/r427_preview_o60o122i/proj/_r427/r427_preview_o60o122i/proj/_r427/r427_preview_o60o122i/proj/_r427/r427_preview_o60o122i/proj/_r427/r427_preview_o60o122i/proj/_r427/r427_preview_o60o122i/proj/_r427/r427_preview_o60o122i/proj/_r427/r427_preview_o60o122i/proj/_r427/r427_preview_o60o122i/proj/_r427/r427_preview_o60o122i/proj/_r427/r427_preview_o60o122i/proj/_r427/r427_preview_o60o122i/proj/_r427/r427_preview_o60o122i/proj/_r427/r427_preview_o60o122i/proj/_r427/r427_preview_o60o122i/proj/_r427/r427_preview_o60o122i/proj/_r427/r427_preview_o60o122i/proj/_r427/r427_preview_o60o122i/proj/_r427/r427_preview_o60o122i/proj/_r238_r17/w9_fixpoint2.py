"""R238 step 9: the closing line must carry different numbers per file (each file's own size),
which step 8 got wrong by writing the same text everywhere.  Fix with per-file fixed points.
Roll back step 8's identical line first (verified by exact tail match), then append the right one.
"""
import hashlib, os, re, time
BASE = '/home/t628/projects/ra2-campaign-forge'
BKD = BASE + '/lead/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')
def sha(b): return hashlib.sha256(b).hexdigest()
F = [
    ('R14', BASE + '/lead/next_re_20261117_r14/R14_COMMON.md', 1081),
    ('GOAL', BASE + '/lead/GOAL_THREE_TARGETS_20261018.md', 337),
    ('LOCK', BASE + '/lead/LEAD_LOCK', 137),
    ('BOARD', BASE + '/lead/next_re_20261117_r14/STATUS_BOARD.md', 0),
]
# step 8 tail (same text appended to all four)
tail8 = None
for k, p, cr in F:
    b = open(p, 'rb').read()
    i = b.rfind('**本轮终态（含本行实测'.encode())
    assert i > 0, k
    t = b[i:]
    if tail8 is None:
        tail8 = t
    assert t == tail8, 'step-8 tails differ for ' + k
print('step-8 tail bytes', len(tail8))
stripped = {}
for k, p, cr in F:
    old = open(p, 'rb').read()
    assert old.endswith(tail8)
    stripped[k] = old[:-len(tail8)]
# per-file fixed point: each file's own line quotes all four final sizes
def mk(v):
    return ('**本轮终态（含本行实测，数值为本行追加之后的盘上状态）.** R14_COMMON %d B / CR 1081；'
            'GOAL %d B / CR 337 / 794 节末 §1335；LEAD_LOCK %d B / CR 137；STATUS_BOARD %d 行 / CR 0；'
            'BOARD_ARCHIVE CR 2952；check_disc.py 0 FAIL。上一条落盘事故注记里的 GOAL 5810459 B / 794 节'
            '是重建当时的即时值，其后注记已使其增长至本行数值。\n'
            % (v['R14'], v['GOAL'], v['LOCK'], v['BOARD']))
base = {k: len(stripped[k]) for k, p, cr in F}
blines = {k: stripped[k].count(b'\n') for k, p, cr in F}
L = 420
for _ in range(40):
    v = {k: base[k] + L for k in base}
    n = max(len(mk(v).encode()) for k in F)
    if n == L:
        break
    L = n
else:
    raise AssertionError('no fixed point')
final_txt = {k: mk({j: base[j] + L for j in base}).encode() for k in base}
assert all(len(t) == L for t in final_txt.values()), {k: len(t) for k, t in final_txt.items()}
for k, p, cr in F:
    old = stripped[k]
    assert old.count(b'\r') == cr
    new = old + final_txt[k]
    assert len(new) == base[k] + L
    assert new.count(b'\r') == cr
    if k == 'BOARD':
        assert new.count(b'\n') <= 300, new.count(b'\n')
    if k == 'GOAL':
        ids = [int(m.group(1)) for m in re.finditer(rb'^##\s+\xc2\xa7(\d+)', new, re.M)]
        assert ids[-1] == 1335 and len(ids) == 794
    dst = '%s/%s.before_r238_fixpoint2_%s.bak' % (BKD, os.path.basename(p), STAMP)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(open(p, 'rb').read())
    assert sha(open(p, 'rb').read()) == sha(open(dst, 'rb').read())
    with open(p, 'wb') as f:
        f.write(new)
    back = open(p, 'rb').read()
    assert back == new, 'read-back ' + k
    print('OK %-6s %d B CR %d lines %d' % (k, len(back), back.count(b'\r'), back.count(b'\n')))
