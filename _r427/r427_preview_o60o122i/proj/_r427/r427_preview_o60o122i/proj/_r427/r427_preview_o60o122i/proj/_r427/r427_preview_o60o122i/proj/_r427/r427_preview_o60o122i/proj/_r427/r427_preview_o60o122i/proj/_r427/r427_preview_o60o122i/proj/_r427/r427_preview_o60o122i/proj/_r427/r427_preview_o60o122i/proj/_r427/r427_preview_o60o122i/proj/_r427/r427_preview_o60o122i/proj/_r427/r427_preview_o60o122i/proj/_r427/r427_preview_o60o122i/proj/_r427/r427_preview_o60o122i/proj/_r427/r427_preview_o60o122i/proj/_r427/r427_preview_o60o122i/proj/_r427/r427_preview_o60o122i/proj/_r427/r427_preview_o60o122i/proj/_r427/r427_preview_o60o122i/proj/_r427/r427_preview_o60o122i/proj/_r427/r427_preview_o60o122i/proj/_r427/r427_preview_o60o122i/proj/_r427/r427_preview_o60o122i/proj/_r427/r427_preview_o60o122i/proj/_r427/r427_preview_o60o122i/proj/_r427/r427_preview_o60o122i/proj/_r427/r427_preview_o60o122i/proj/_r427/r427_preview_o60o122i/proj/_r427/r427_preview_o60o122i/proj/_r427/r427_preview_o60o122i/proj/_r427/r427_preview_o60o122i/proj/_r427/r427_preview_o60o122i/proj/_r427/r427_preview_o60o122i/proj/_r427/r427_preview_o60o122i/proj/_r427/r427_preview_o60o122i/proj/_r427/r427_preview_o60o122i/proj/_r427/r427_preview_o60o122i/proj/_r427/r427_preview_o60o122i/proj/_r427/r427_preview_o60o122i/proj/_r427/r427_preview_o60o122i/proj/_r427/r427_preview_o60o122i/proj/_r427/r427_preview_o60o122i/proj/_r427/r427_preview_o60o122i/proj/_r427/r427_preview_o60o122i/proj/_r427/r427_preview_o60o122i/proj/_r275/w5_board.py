# -*- coding: utf-8 -*-
"""R275: STATUS_BOARD 追加 R275 段（全 LF，CR 保持 0，总行数 <= 300）。"""
import os,re,time,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
SB=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
BA=ROOT+'/lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
BASE=ROOT+'/R17_LEAD_BASELINE'
old=open(SB,'rb').read(); arc=open(BA,'rb').read()
def ck(n,c,d=''): print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else '')); assert c,n+str(d)
ck('B0 CR=0',old.count(b'\r')==0,old.count(b'\r'))
ck('B0b 归档 CR=2952',arc.count(b'\r')==2952,arc.count(b'\r'))
lines=old.decode('utf-8').count('\n')
ck('B1 行数 248',lines==248,lines)
print('当前行数',lines,'阈值 260 →', '需归档' if lines>=260 else '不需归档')
NEW=open('/dev/stdin').read() if False else None
SEC=open('_r275/board_r275.md',encoding='utf-8').read()
assert '\r' not in SEC
newtxt=old.decode('utf-8')
# 追加在文件末尾
newtxt=newtxt.rstrip('\n')+'\n\n'+SEC.rstrip('\n')+'\n'
newb=newtxt.encode('utf-8')
n2=newb.count(b'\n')
ck('B2 新 CR=0',newb.count(b'\r')==0,newb.count(b'\r'))
ck('B3 新行数 <= 300',n2<=300,n2)
dst='%s/STATUS_BOARD.md.before_r275_%s.bak'%(BASE,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
open(SB,'wb').write(newb)
chk=open(SB,'rb').read()
ck('B4 回读 CR=0 且含 R275',chk.count(b'\r')==0 and 'R275'.encode() in chk)
ck('B5 旧内容为前缀',chk.startswith(old.rstrip(b'\n')))
ck('B6 归档未动',open(BA,'rb').read().count(b'\r')==2952)
print('lines',chk.count(b'\n'),'bytes',len(chk),'sha',hashlib.sha256(chk).hexdigest()[:16])
