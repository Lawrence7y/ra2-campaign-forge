"""R228 w2: append the four ledger sections under write discipline."""
import hashlib
import os
import time

BASE = '/home/t628/projects/ra2-campaign-forge'
D = BASE + '/lead/next_re_20261117_r14'
LED = BASE + '/lead'
BASELINE = D + '/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d_%H%M%S')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def append(path, secpath, exp_cr, name, max_lf=None):
    old = open(path, 'rb').read()
    old_sha = sha(old)
    old_cr = old.count(b'\r')
    assert old_cr == exp_cr, '%s CR %d != %d' % (name, old_cr, exp_cr)
    payload = open(secpath, 'rb').read()
    assert b'\r' not in payload, 'payload must be LF-only: ' + name
    bak = os.path.join(BASELINE, '%s.before_r228_%s.bak' % (name, STAMP))
    fd = os.open(bak, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    try:
        os.write(fd, old)
    finally:
        os.close(fd)
    assert sha(open(bak, 'rb').read()) == old_sha, 'backup mismatch ' + name
    new = old + payload
    with open(path, 'wb') as f:
        f.write(new)
    back = open(path, 'rb').read()
    assert sha(back) == sha(new), 'write verify failed ' + name
    assert back.count(b'\r') == exp_cr, 'CR drifted ' + name
    assert len(back) == len(old) + len(payload), 'size delta ' + name
    lf = back.count(b'\n')
    print('%-24s %d -> %d B  CR=%d  LF %d -> %d  %s'
          % (name, len(old), len(back), back.count(b'\r'), old.count(b'\n'), lf,
             'OK' if max_lf is None or lf <= max_lf else 'LINE-BUDGET-EXCEEDED'))
    print('    backup %s  old_sha %s  new_sha %s'
          % (os.path.basename(bak), old_sha[:16], sha(back)[:16]))
    return lf


if __name__ == '__main__':
    append(D + '/R14_COMMON.md', '/home/t628/projects/ra2-campaign-forge/_r228_r17/sec_r14.md', 1081, 'R14_COMMON')
    append(LED + '/GOAL_THREE_TARGETS_20261018.md', '/home/t628/projects/ra2-campaign-forge/_r228_r17/sec_goal.md', 337, 'GOAL_THREE')
    append(LED + '/LEAD_LOCK', '/home/t628/projects/ra2-campaign-forge/_r228_r17/sec_lock.md', 137, 'LEAD_LOCK')
    append(D + '/STATUS_BOARD.md', '/home/t628/projects/ra2-campaign-forge/_r228_r17/sec_board.md', 0, 'STATUS_BOARD', max_lf=300)
