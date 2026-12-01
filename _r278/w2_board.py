# -*- coding: utf-8 -*-
"""R278 看板追加：STATUS_BOARD.md 第 278 轮记录（全 LF、CR=0、<=300 行）。"""
import os, re, time, sys
ROOT='/home/t628/projects/ra2-campaign-forge'
P=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
BASE=ROOT+'/R17_LEAD_BASELINE'
fails=[]
def ck(n,c,d=''):
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
    if not c: fails.append(n)
b=open(P,'rb').read()
dst='%s/%s.before_r278_board_%s.bak'%(BASE,os.path.basename(P),time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(b)
ck('B0 CR=0',b.count(b'\r')==0,b.count(b'\r'))
ck('B0b 行数 < 300',b.count(b'\n')<300,b.count(b'\n'))
t=b.decode('utf-8')
ck('B1 末段是 R277',re.findall(r'^## (R\d+)',t,re.M)[-1]=='R277',re.findall(r'^## (R\d+)',t,re.M)[-3:])
SEC=open(ROOT+'/_r278/board_r278.md',encoding='utf-8').read()
ck('B2 段内无反引号','`' not in SEC,SEC.count('`'))
new=(t.rstrip('\n')+'\n\n'+SEC).encode('utf-8')
ck('B3 新 CR=0',new.count(b'\r')==0,new.count(b'\r'))
ck('B4 新行数 <=300',new.count(b'\n')<=300,new.count(b'\n'))
open(P,'wb').write(new)
chk=open(P,'rb').read()
ck('B5 回读 CR=0 且含 R278',chk.count(b'\r')==0 and b'## R278' in chk,(chk.count(b'\r'),chk.count(b'\n')))
print('board bytes %d -> %d lines %d -> %d'%(len(b),len(chk),b.count(b'\n'),chk.count(b'\n')))
print('FAILS',fails)
sys.exit(1 if fails else 0)
