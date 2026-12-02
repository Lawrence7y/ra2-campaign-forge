#!/usr/bin/env python3
# R293R gate C16b re-pin and four-piece append with exclusive backup discipline.
# Run only after evidence scripts are final; recomputes section bodies from disk.
from pathlib import Path
import hashlib, datetime, re

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT / 'lead/next_re_20261117_r14'
BL = BASE / 'R17_LEAD_BASELINE'
BL.mkdir(exist_ok=True)
FILES = {
    'R14_COMMON': BASE / 'R14_COMMON.md',
    'GOAL': ROOT / 'lead/GOAL_THREE_TARGETS_20261018.md',
    'LEAD_LOCK': ROOT / 'lead/LEAD_LOCK',
    'STATUS_BOARD': BASE / 'STATUS_BOARD.md',
    'CHECK_DISC': BASE / 'check_disc.py',
}
EXPECT_CR = {'R14_COMMON': 1081, 'GOAL': 337, 'LEAD_LOCK': 137, 'STATUS_BOARD': 0}
stamp = datetime.datetime.now().strftime('%Y%m%d%H%M%S')

def sh(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

# exclusive unique backups, wx mode
backups = {}
for k, p in FILES.items():
    b = BL / f'R293R_{k}_{stamp}.bak'
    with b.open('xb') as f:
        f.write(p.read_bytes())
    backups[k] = b

# assert expected CR on the three invariant files plus board
for k, exp in EXPECT_CR.items():
    assert backups[k].read_bytes().count(b'\r') == exp, (k, 'unexpected CR')

# recompute section sizes after the new section is appended - handled by caller pass

def atomic_write(p, data, key):
    old = sh(p)
    assert old == sh(backups[key]), key
    p.write_bytes(data)
    assert p.read_bytes() == data, key

# Body text is injected by the orchestrator; this module only supplies helpers.
