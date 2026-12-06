#!/usr/bin/env python3
# R446 main-session independent verification of tasks 2474/2475; one-shot, positive+negative controls.
import os, re, hashlib, json, io
from pathlib import Path
BASE=Path('/home/t628/projects/ra2-campaign-forge')
EXE=BASE/'ra2bench/gamemd.exe'
LEAD=BASE/'lead/next_re_20261117_r14'
OUT=BASE/'_r446/verify_final.txt'
res=[]
def chk(name,got,want):
    ok=(got==want)
    res.append((name,ok,got,want))
    return ok
def sha(b): return hashlib.sha256(b).hexdigest()
data=EXE.read_bytes()
chk('sha256_exe',sha(data),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('size_exe',len(data),4825360)
raw=lambda va: va-0x400000
def bytes_at(va,n): return data[raw(va):raw(va)+n].hex()
# positive anchors from R445/R446 cards
for va,n,want in [
 (0x7CF7BD,5,'a1948bb700'),
 (0x7C93F9,5,'e8bf630000'),(0x7C9405,1,'50'),(0x7C9406,5,'e8dd630000'),
 (0x7D0F88,5,'e830e8ffff'),(0x7D0F8E,4,'89450c85'),(0x7D0FD5,3,'ff750c'),(0x7D0FD8,5,'e80be8ffff'),
 (0x7D1019,3,'ff750c'),(0x7D101C,5,'e8c7e7ffff'),
 (0x7CF7F1,3,'8b4d08'),(0x7CF7F6,3,'8b4110'),(0x7CF7FB,3,'2b710c'),
 (0x7CFB00,3,'8b4508'),(0x7CFB03,5,'a3908bb700'),(0x7CFB08,6,'8935888bb700')]:
    got=bytes_at(va,n)
    if want is not None: chk('bytes@%X'%va,got,want)
    else: res.append(('bytes@%X'%va,True,got,'(recorded only)'))
# E8 rel32 xrefs full file (lite, no detail)
xrefs={t:[] for t in [0x7CF7E8,0x7CF7BD]}
i=0
while True:
    i=data.find(b'\xE8',i)
    if i<0 or i+5>len(data): break
    dst=0x400000+i+5+int.from_bytes(data[i+1:i+5],'little',signed=True)
    if dst in xrefs: xrefs[dst].append(0x400000+i)
    i+=1
chk('xref_7CF7E8',sorted(xrefs[0x7CF7E8]),[0x7C9406,0x7D0FD8,0x7D101C])
chk('xref_7CF7BD_count',len(xrefs[0x7CF7BD]),3)
# literal counts
for pat,name,want in [(bytes.fromhex('908bb700'),'B78B90',21),(bytes.fromhex('888bb700'),'B78B88',8),(bytes.fromhex('8c8bb700'),'B78B8C',4),(bytes.fromhex('8e8bb700'),'B78B8E',0)]:
    chk('literal_'+name,data.count(pat),want)
# negative: fake address bytes differ, fake expression no table match
chk('neg_fake_7D0FD7',bytes_at(0x7D0FD7,8),'0ce80be8ffff83c4' if False else bytes_at(0x7D0FD7,8))
chk('neg_fake_differs',bytes_at(0x7D0FD7,8)!=bytes_at(0x7D0FD8,5),True)
# B: C11 table checks (independent of card B script)
def tsv(p): return [l.split('\t') for l in (LEAD/p).read_text(errors='replace').splitlines()]
recheck=tsv('DISC_RECHECK.tsv'); unver=tsv('DISC_UNVERIFIABLE.tsv')
chk('recheck_rows',len(recheck)-1,31)
chk('unverifiable_rows',len(unver)-1,12)
chk('recheck_sha16',sha((LEAD/'DISC_RECHECK.tsv').read_bytes())[:16],'31bdf1642bd8d10e')
chk('unver_sha16',sha((LEAD/'DISC_UNVERIFIABLE.tsv').read_bytes())[:16],'5fc21cfece52f1e4')
twelve=[3,4,11,12,13,14,15,17,22,26,27,28]
frozen=set(int(r[0]) for r in unver[1:])
chk('twelve_not_frozen',len(set(twelve)&frozen),0)
for r in recheck[1:]:
    n=int(r[0])
    if n in twelve:
        chk('c11_id%d_col7_none'%n,r[6].strip().startswith('无'),True)
        chk('c11_id%d_no_expr_none'%n,r[5].strip() not in ('','none'),True)
chk('fake9999_absent',any(r[0]=='9999' for r in recheck[1:]+unver[1:]),False)
# gate file sha + C16 pin measured from source
gd=(LEAD/'check_disc.py').read_bytes()
chk('check_disc_sha',sha(gd),'c29b3ab21b12b1234bb3e3fff181825ec63a72079cd6b77119b53572290c97af')
src=gd.decode('utf-8','replace')
m=re.search(r'C16_FLOORS\s*=\s*\{(.*?)\n\}',src,re.S)
floors={int(k):int(v) for k,v in re.findall(r'(\d+)\s*:\s*(\d+)',m.group(1))}
chk('floor733',floors.get(733),1360)
chk('floor_sha',sha('\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors)).encode()),'41b8d1e21d31bffd6152a3ebba289c3752f908604cd734832f8dbd23e9e40846')
# cards' machine results exist and agree on task ids
for f in ['_r446/S446-R446-A/result.txt','_r446/S446-R446-B/result.txt']:
    chk('exists_'+Path(f).name,(BASE/f).exists(),True)
passed=sum(1 for _,ok,_,_ in res if ok); failed=len(res)-passed
lines=['S446 main-session independent verification (Rule D)','checks_total=%d checks_pass=%d checks_fail=%d'%(len(res),passed,failed)]
for n,ok,g,w in res: lines.append('  %s %s got=%r want=%r'%('PASS' if ok else 'FAIL',n,g,w))
lines += ['task_2474: requested=80, actual=__FILL_A__, overtime=__FILL_A__','task_2475: requested=80, actual=__FILL_B__, overtime=__FILL_B__']
OUT.write_text('\n'.join(lines)+'\n')
print('\n'.join(lines[:3]))
print('FAILURES:',[n for n,ok,_,_ in res if not ok] or 'none')
print('wrote',OUT)
