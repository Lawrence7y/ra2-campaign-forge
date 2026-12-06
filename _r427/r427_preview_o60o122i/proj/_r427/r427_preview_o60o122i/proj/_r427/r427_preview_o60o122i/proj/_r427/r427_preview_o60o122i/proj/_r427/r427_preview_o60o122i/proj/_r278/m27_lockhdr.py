# -*- coding: utf-8 -*-
"""R278 m27: fix LEAD_LOCK heading to the machine-parsed form (## CODE · R17 第 N 轮)."""
import hashlib,os,time
P='/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK'
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
b=open(P,'rb').read()
old=b'## SD \xc2\xb7 R291\xef\xbc\x88harness \xe8\xbd\xae\xe6\xac\xa1 278\xef\xbc\x89\xc2\xb7 '
assert b.count(old)==1, b.count(old)
bak=os.path.join(BASE,'LEAD_LOCK.before_R291_hdr_%s.bak'%time.strftime('%Y%m%d_%H%M%S'))
with open(bak,'xb') as f: f.write(b)
new='## SD · R17 第 278 轮（2026-12-02）· '.encode('utf-8')
nb=b.replace(old,new)
assert b'\r' not in new
with open(P,'wb') as f: f.write(nb)
back=open(P,'rb').read()
assert back==nb
import re
txt=back.decode('utf-8')
codes=re.findall(r'(?m)^##\s+([A-Z]{2,3})\s+·\s+R17\s+第\s+(\d+)\s+轮',txt)
print('BACKUP',bak)
print('CR',back.count(b'\r'),'LF',back.count(b'\n'),'bytes',len(back),'sha',hashlib.sha256(back).hexdigest()[:16])
print('last codes',codes[-3:])
