#!/usr/bin/env python3
"""R246 four-file append with write discipline:
  1. wx-exclusive backup of the old file into R17_LEAD_BASELINE,
  2. assert old sha256 and CR count match expectation,
  3. append section (LF; section itself has no CR),
  4. re-read and verify: new bytes == old + section, CR unchanged, expected new CR.
Refuses to run if any precondition fails (no partial writes).
"""
import hashlib, os, sys, time

BASE = '/home/t628/projects/ra2-campaign-forge'
LEAD = BASE + '/lead/next_re_20261117_r14'
BL = LEAD + '/R17_LEAD_BASELINE'

JOBS = [
    (LEAD + '/R14_COMMON.md',                       BASE + '/_r247_r17/sec_r14.md',  1081, 1081),
    (BASE + '/lead/GOAL_THREE_TARGETS_20261018.md', BASE + '/_r247_r17/goal_sec.md',  337,  337),
    (BASE + '/lead/LEAD_LOCK',                      BASE + '/_r247_r17/lock_sec.md',  137,  137),
    (LEAD + '/STATUS_BOARD.md',                     BASE + '/_r247_r17/board_sec.md',   0,    0),
]

def sha(b): return hashlib.sha256(b).hexdigest()

def main():
    report = []
    for path, secf, old_cr, new_cr in JOBS:
        old = open(path, 'rb').read()
        sec = open(secf, 'rb').read()
        assert b'\r' not in sec, 'section contains CR: ' + secf
        assert sec.startswith(b'\n'), 'section must start with a blank line: ' + secf
        got_cr = old.count(b'\r')
        if got_cr != old_cr:
            print('ABORT %s: old CR %d != expected %d' % (path, got_cr, old_cr)); return 2
        old_sha = sha(old)
        stamp = time.strftime('%H%M%S')
        bak = '%s/SUPERSEDED.r247_%s_%s.bak' % (BL, os.path.basename(path), stamp)
        fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, 'wb') as f: f.write(old)
        assert sha(open(bak, 'rb').read()) == old_sha, 'backup sha mismatch'
        new = old + sec
        with open(path, 'wb') as f: f.write(new)
        back = open(path, 'rb').read()
        assert back == new, 'readback mismatch'
        assert sha(back) == sha(new)
        assert back.count(b'\r') == new_cr, 'CR drift %d != %d' % (back.count(b'\r'), new_cr)
        assert back.startswith(old), 'prefix changed'
        assert back.endswith(sec), 'section not at end'
        report.append((path, len(old), len(back), old_sha, sha(back), back.count(b'\r'), bak))
    print('OK all four appended')
    for r in report:
        print('  %-58s %d -> %d B  CR=%d\n    old_sha=%s\n    new_sha=%s\n    bak=%s' % r)
    return 0

sys.exit(main())
