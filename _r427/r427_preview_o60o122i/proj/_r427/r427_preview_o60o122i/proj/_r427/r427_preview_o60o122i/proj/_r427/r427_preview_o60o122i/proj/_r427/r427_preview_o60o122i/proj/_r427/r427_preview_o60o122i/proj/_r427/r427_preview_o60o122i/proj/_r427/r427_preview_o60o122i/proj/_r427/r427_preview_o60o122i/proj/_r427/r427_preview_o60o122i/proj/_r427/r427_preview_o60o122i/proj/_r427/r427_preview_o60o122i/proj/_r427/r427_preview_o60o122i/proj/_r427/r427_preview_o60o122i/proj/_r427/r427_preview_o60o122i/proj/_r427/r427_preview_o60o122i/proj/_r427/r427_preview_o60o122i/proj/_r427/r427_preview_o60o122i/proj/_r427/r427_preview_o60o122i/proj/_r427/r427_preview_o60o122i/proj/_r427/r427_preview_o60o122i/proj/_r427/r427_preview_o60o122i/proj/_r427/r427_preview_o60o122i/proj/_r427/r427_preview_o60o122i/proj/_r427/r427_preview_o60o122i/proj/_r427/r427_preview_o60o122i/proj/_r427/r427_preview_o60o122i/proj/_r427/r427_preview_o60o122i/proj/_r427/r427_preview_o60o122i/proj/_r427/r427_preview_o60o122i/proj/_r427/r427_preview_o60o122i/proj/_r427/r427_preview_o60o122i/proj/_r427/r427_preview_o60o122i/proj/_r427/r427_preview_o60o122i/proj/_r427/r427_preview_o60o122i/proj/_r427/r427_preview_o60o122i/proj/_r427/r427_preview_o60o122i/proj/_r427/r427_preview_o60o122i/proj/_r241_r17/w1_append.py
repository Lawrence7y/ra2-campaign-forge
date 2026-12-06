# -*- coding: utf-8 -*-
import hashlib, os, sys, datetime, re
BASE='/home/t628/projects/ra2-campaign-forge'
LEAD=BASE+'/lead'
R14D=LEAD+'/next_re_20261117_r14'
BAK=BASE+'/R17_LEAD_BASELINE'
ts=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def crc(p): return open(p,'rb').read().count(b'\r')
def backup(p, tag):
    b=BAK+'/%s.before_r241_%s_%s.bak' % (os.path.basename(p), tag, ts)
    fd=os.open(b, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    assert sha(b)==sha(p), 'backup mismatch'
    return b

BOARD=R14D+'/STATUS_BOARD.md'
ARCH=R14D+'/BOARD_ARCHIVE.md'
board=open(BOARD,'rb').read()
assert board.count(b'\r')==0, 'board has CR'
lines=board.decode('utf-8').split('\n')
if lines and lines[-1]=='' : lines=lines[:-1]
print('board lines before =', len(lines))
# split into sections at lines starting with '## '
idx=[i for i,l in enumerate(lines) if l.startswith('## ')]
print('sections:', len(idx), [lines[i][:34] for i in idx])
assert idx[0]==0
# archive earliest 2 sections
cut = idx[2] if len(idx)>2 else len(lines)
arch_part = lines[:cut]
rest = lines[cut:]
print('archiving %d lines (2 sections) ; remaining %d' % (len(arch_part), len(rest)))
arch=open(ARCH,'rb').read()
assert arch.count(b'\r')==2952, arch.count(b'\r')
body=('\n'.join(arch_part)+'\n').encode()
assert b'\r' not in body
backup(ARCH,'archive')
with open(ARCH,'ab') as f: f.write(b'\n'+body)
newarch=open(ARCH,'rb').read()
assert newarch[:len(arch)]==arch
assert newarch.count(b'\r')==2952
print('ARCHIVE %d -> %d B ; CR=%d' % (len(arch), len(newarch), newarch.count(b'\r')))
backup(BOARD,'board_prearchive')
newbl=('\n'.join(rest)+'\n').encode()
with open(BOARD,'wb') as f: f.write(newbl)
print('board after archive = %d lines' % (len(rest)))

PLAN=[(R14D+'/R14_COMMON.md',1081,BASE+'/_r241_r17/sec_r14.md','r14'),
      (LEAD+'/GOAL_THREE_TARGETS_20261018.md',337,BASE+'/_r241_r17/goal_sec.md','goal'),
      (LEAD+'/LEAD_LOCK',137,BASE+'/_r241_r17/lock_sec.md','lock'),
      (BOARD,0,BASE+'/_r241_r17/board_sec.md','board')]
for p,cr,secf,tag in PLAN:
    old_crc=crc(p); old=open(p,'rb').read()
    assert old_crc==cr, '%s CR %d != %d' % (p, old_crc, cr)
    sec=open(secf,'rb').read()
    assert b'\r' not in sec, '%s section has CR' % tag
    backup(p, tag)
    with open(p,'ab') as f: f.write(sec)
    new=open(p,'rb').read()
    assert new[:len(old)]==old, '%s prefix changed' % tag
    assert crc(p)==cr, '%s CR drift' % tag
    print('%-6s appended %d B ; total %d B ; CR=%d ; sha=%s' % (tag, len(sec), len(new), crc(p), sha(p)[:16]))
for tag,p in (('BOARD',BOARD),('ARCH',ARCH)):
    d=open(p,'rb').read()
    print('%s lines=%d cr=%d bytes=%d' % (tag, d.count(b'\n'), d.count(b'\r'), len(d)))
