"""R238 step 8: append a self-consistent closing line (numbers = the state AFTER this very
append), computed to a fixed point so no size is a stale quote."""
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
base = {k: len(open(p, 'rb').read()) for k, (p, cr) in F.items()}
board_lines = open(F['BOARD'][0], 'rb').read().count(b'\n')
def line(v):
    return ('**本轮终态（含本行实测，数值为本行追加之后的盘上状态）.** R14_COMMON %d B / CR 1081；'
            'GOAL %d B / CR 337 / 794 节末 §1335；LEAD_LOCK %d B / CR 137；STATUS_BOARD %d 行 / CR 0；'
            'BOARD_ARCHIVE CR 2952；check_disc.py 0 FAIL。上一条落盘事故注记里的 GOAL 5810459 B / 794 节'
            '是重建当时的即时值，其后两段注记已使其增长至本行数值。\n'
            % (v['R14'], v['GOAL'], v['LOCK'], v['BOARD']))
L = len(line({k: base[k] for k in base}).encode())
for _ in range(20):
    v = {k: base[k] + L for k in base}
    nl = len(line(v).encode())
    if nl == L:
        break
    L = nl
else:
    raise AssertionError('no fixed point')
v = {k: base[k] + L for k in base}
txt = line(v).encode()
assert len(txt) == L
for k, (p, cr) in F.items():
    old = open(p, 'rb').read()
    assert len(old) == base[k]
    assert old.count(b'\r') == cr
    new = old + txt
    assert len(new) == v[k]
    assert new.count(b'\r') == cr
    if k == 'BOARD':
        assert new.count(b'\n') == board_lines + 1 <= 300, new.count(b'\n')
    if k == 'GOAL':
        ids = [int(m.group(1)) for m in re.finditer(rb'^##\s+\xc2\xa7(\d+)', new, re.M)]
        assert ids[-1] == 1335 and len(ids) == 794
    dst = '%s/%s.before_r238_fixpoint_%s.bak' % (BKD, os.path.basename(p), STAMP)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(old)
    assert sha(open(p, 'rb').read()) == sha(old)
    with open(p, 'wb') as f:
        f.write(new)
    back = open(p, 'rb').read()
    assert back == new, 'read-back ' + k
    print('OK %-6s size %d (predicted %d) CR %d lines %d' % (k, len(back), v[k], back.count(b'\r'), back.count(b'\n')))
print('line bytes', L)
