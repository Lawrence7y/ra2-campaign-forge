#!/usr/bin/env python3
from pathlib import Path
import hashlib, datetime
ROOT=Path('/home/t628/projects/ra2-campaign-forge'); BASE=ROOT/'R17_LEAD_BASELINE'
f=ROOT/'lead/GOAL_THREE_TARGETS_20261018.md'
old=f.read_bytes()
assert old.count(b'\r')==337
oldsha=hashlib.sha256(old).hexdigest()
needle=b'R321 static: threshold accessors'
assert old.count(needle)==1
new=old.replace(needle,b'## \xc2\xa71620\n'+needle,1)
assert new.count(b'\r')==337
ts=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
bp=BASE/f'{ts}_R321_LEDGER_FIX_{oldsha[:10]}.bak'
with bp.open('xb') as fh: fh.write(old)
assert bp.read_bytes()==old
with f.open('wb') as fh: fh.write(new)
rb=f.read_bytes(); assert rb==new and rb.count(b'\r')==337
print('FIXED ledger section header, old_sha',oldsha,'backup',bp.name)
