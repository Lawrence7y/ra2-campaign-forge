#!/usr/bin/env python3
# R283 four-piece writer: exclusive backup (O_EXCL) -> assert old sha256 + CR -> single write ->
# read back verify. Keeps CR counts at 1081 / 137 / 337 / 0.
import os, hashlib, sys, datetime
ROOT='/home/t628/projects/ra2-campaign-forge'
R14=f'{ROOT}/lead/next_re_20261117_r14'
BASE=f'{R14}/R17_LEAD_BASELINE'
TS=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')

TARGETS={
 'R14_COMMON':      (f'{R14}/R14_COMMON.md', 1081),
 'LEAD_LOCK':       (f'{ROOT}/lead/LEAD_LOCK', 137),
 'LEDGER':          (f'{ROOT}/lead/GOAL_THREE_TARGETS_20261018.md', 337),
 'STATUS_BOARD':    (f'{R14}/STATUS_BOARD.md', 0),
}
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def crlf(p):
    d=open(p,'rb').read()
    return d.count(b'\r'), d.count(b'\n'), len(d)

def backup_once(p):
    """exclusive create; returns backup path"""
    h=sha(p)[:16]
    b=f'{BASE}/R283_{os.path.basename(p)}_{h}_{TS}.bak'
    fd=os.open(b, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    return b

def write_verified(p, old_sha, old_cr, new_text, expect_cr):
    assert sha(p)==old_sha, 'sha drift before write: %s' % p
    d=open(p,'rb').read(); assert d.count(b'\r')==old_cr, 'CR drift before write'
    b=backup_once(p)
    assert sha(b)==old_sha, 'backup corrupt'
    with open(p,'wb') as f: f.write(new_text.encode('utf-8'))
    d2=open(p,'rb').read()
    assert d2.count(b'\r')==expect_cr, 'CR mismatch after write: %d vs %d' % (d2.count(b'\r'), expect_cr)
    assert d2.count(b'\n')==new_text.count('\n'), 'LF mismatch after write'
    assert d2.decode('utf-8')==new_text, 'readback mismatch'
    return b, hashlib.sha256(d2).hexdigest(), len(d2), d2.count(b'\n')

if __name__=='__main__':
    for k,(p,cr) in TARGETS.items():
        c,l,by=crlf(p)
        print('%-14s CR=%-5d LF=%-6d bytes=%-9d sha=%s' % (k,c,l,by,sha(p)[:16]))
