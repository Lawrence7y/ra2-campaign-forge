"""R238 step 10: the closing line written by step 9 mislabelled STATUS_BOARD's BYTE count as a
line count (82756 行).  Strip that line from all four files and re-append a corrected line
computed to a per-file fixed point that quotes both bytes and lines for STATUS_BOARD."""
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
MARK = '**本轮终态（含本行实测'.encode()
tail = None
for k, p, cr in F:
    b = open(p, 'rb').read()
    i = b.rfind(MARK)
    assert i > 0, k
    t = b[i:]
    if tail is None:
        tail = t
    assert t == tail, 'tails differ ' + k
print('old tail bytes', len(tail))
assert b'82756 \xe8\xa1\x8c' in tail, 'unexpected tail content'
stripped = {}
for k, p, cr in F:
    old = open(p, 'rb').read()
    assert old.endswith(tail)
    stripped[k] = old[:-len(tail)]
    assert stripped[k].count(b'\r') == cr
base = {k: len(stripped[k]) for k, p, cr in F}
blines = stripped['BOARD'].count(b'\n')
def mk(v, vl):
    return ('**本轮终态（含本行实测；数值为本行追加之后的盘上状态，重打上一行的口径错误）.** '
            'R14_COMMON %d B / CR 1081；GOAL %d B / CR 337 / 794 节末 §1335；LEAD_LOCK %d B / CR 137；'
            'STATUS_BOARD %d B / %d 行 / CR 0（上一行把字节数误标成行数）；BOARD_ARCHIVE CR 2952；'
            'check_disc.py 0 FAIL。落盘事故注记里的 GOAL 5810459 B 是重建当时的即时值。\n'
            % (v['R14'], v['GOAL'], v['LOCK'], v['BOARD'], vl))
L = 460
for _ in range(60):
    v = {k: base[k] + L for k in F and base}
    n = len(mk({k: base[k] + L for k in base}, blines + 1).encode())
    if n == L:
        break
    L = n
else:
    raise AssertionError('no fixed point')
txt = mk({k: base[k] + L for k in base}, blines + 1).encode()
assert len(txt) == L, (len(txt), L)
for k, p, cr in F:
    old = stripped[k]
    new = old + txt
    assert len(new) == base[k] + L
    assert new.count(b'\r') == cr
    if k == 'BOARD':
        assert new.count(b'\n') == blines + 1 <= 300
    if k == 'GOAL':
        ids = [int(m.group(1)) for m in re.finditer(rb'^##\s+\xc2\xa7(\d+)', new, re.M)]
        assert ids[-1] == 1335 and len(ids) == 794
    dst = '%s/%s.before_r238_erratum_%s.bak' % (BKD, os.path.basename(p), STAMP)
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(open(p, 'rb').read())
    with open(p, 'wb') as f:
        f.write(new)
    back = open(p, 'rb').read()
    assert back == new, 'read-back ' + k
    print('OK %-6s %d B CR %d lines %d' % (k, len(back), back.count(b'\r'), back.count(b'\n')))
