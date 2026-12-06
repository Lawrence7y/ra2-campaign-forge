# -*- coding: utf-8 -*-
"""R254 negative controls on the two gates, run against a temp copy of the ledger."""
import os, shutil, subprocess, hashlib, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
V='R17_R131_FACTINDEX_V625'
SRC=TIER+'/'+V+'/FACT_INDEX.tsv'
TMP=ROOT+'/_r254_r17/neg'
os.makedirs(TMP,exist_ok=True)
raw=open(SRC,'rb').read()
lines=raw.decode('utf-8').split('\n')
def find(fid):
    for i,l in enumerate(lines):
        if l.startswith(fid+'\t'): return i
    return -1
def run(cmd,cwd=None):
    p=subprocess.run(cmd,shell=True,capture_output=True,text=True,cwd=cwd,timeout=600)
    return p.returncode,(p.stdout or '')+(p.stderr or '')
F58=find('F58')
# NC1: truncate F58 statement (D6 must FAIL)
l=list(lines); c=l[F58].split('\t'); c[1]=c[1][:2000]; l[F58]='\t'.join(c)
open(TMP+'/nc1.tsv','w').write('\n'.join(l))
# NC2: change F58 grade (D5 must FAIL)
l=list(lines); c=l[F58].split('\t'); c[2]='[流程]'; l[F58]='\t'.join(c)
open(TMP+'/nc2.tsv','w').write('\n'.join(l))
# NC3: drop an evidence path (D7 or D9 must FAIL)
l=list(lines); c=l[F58].split('\t'); c[3]=';'.join(c[3].split(';')[:-3]); l[F58]='\t'.join(c)
open(TMP+'/nc3.tsv','w').write('\n'.join(l))
# make a temp TIER tree so gates read the tampered file
import glob
for tag in ('nc1','nc2','nc3'):
    d=TMP+'/'+tag
    if os.path.isdir(d): shutil.rmtree(d)
    os.makedirs(d)
    shutil.copy(TMP+'/%s.tsv'%tag, d+'/FACT_INDEX.tsv')
def patch(src,dst,old,new):
    s=open(src,encoding='utf-8').read()
    assert old in s, old
    s=s.replace(old,new)
    open(dst,'w',encoding='utf-8').write(s)
    return s
# copy facts_floors with EXPECT_CUR pointed to the tampered file (sha pins left as-is => D0 must FAIL too)
FF=ROOT+'/_r160/facts_floors.py'
print("=== NC1 (truncated F58 statement) ===")
p=FF; dst=TMP+'/ff_nc1.py'
patch(p,dst,"EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%V,
      "EXPECT_CUR = '%s'"%(TMP+'/nc1/FACT_INDEX.tsv'))
rc,out=run('python3 %s'%dst)
print("exit=%d"%rc)
for l in out.split('\n'):
    if 'FAIL' in l or 'D6' in l or 'D0' in l: print("   ",l)
print("=== NC2 (F58 grade changed) ===")
dst=TMP+'/ff_nc2.py'
patch(p,dst,"EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%V,
      "EXPECT_CUR = '%s'"%(TMP+'/nc2/FACT_INDEX.tsv'))
rc,out=run('python3 %s'%dst)
print("exit=%d"%rc)
for l in out.split('\n'):
    if 'FAIL' in l or 'D5' in l: print("   ",l)
print("=== NC3 (evidence dropped) ===")
dst=TMP+'/ff_nc3.py'
patch(p,dst,"EXPECT_CUR = os.path.join(TIER, '%s', 'FACT_INDEX.tsv')"%V,
      "EXPECT_CUR = '%s'"%(TMP+'/nc3/FACT_INDEX.tsv'))
rc,out=run('python3 %s'%dst)
print("exit=%d"%rc)
for l in out.split('\n'):
    if 'FAIL' in l or 'D7' in l or 'D9' in l: print("   ",l)
