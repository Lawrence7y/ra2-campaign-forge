# -*- coding: utf-8 -*-
"""R275: 看板 270 行 >= 260 ⇒ 归档最早 2 段（按轮次号最小：R266、R267）。"""
import hashlib,time,os
p_board='lead/next_re_20261117_r14/STATUS_BOARD.md'
p_arch='lead/next_re_20261117_r14/BOARD_ARCHIVE.md'
def ck(n,c,d=''): print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else '')); assert c,n+str(d)
b=open(p_board,'rb').read(); a=open(p_arch,'rb').read()
ck('C0 board CR=0',b.count(b'\r')==0)
ck('C1 archive CR=2952',a.count(b'\r')==2952,a.count(b'\r'))
lines=b.split(b'\n')
idx=[i for i,l in enumerate(lines) if l.startswith(b'## R')]
names=[lines[i].split(b'\xef\xbc\x88')[0][3:7].decode('ascii','replace') for i in idx]
print('sections:',[(i+1,n) for i,n in zip(idx,names)])
ck('C2 存在 R266 与 R267',names.count('R266')==1 and names.count('R267')==1,names)
i266=names.index('R266'); i267=names.index('R267')
ck('C3 两段相邻',i267==i266+1,(i266,i267))
start=idx[i266]; end=idx[i267+1] if i267+1<len(idx) else len(lines)
seg=b'\n'.join(lines[start:end])
print('归档行 %d..%d（%d 行 / %d 字节）'%(start+1,end,end-start,len(seg)))
keep=lines[:start]+lines[end:]
nb=b'\n'.join(keep)
ck('C4 新看板 CR=0',nb.count(b'\r')==0)
ck('C5 新看板行数 <= 300',nb.count(b'\n')<=300,nb.count(b'\n'))
ck('C6 新看板不再含 R266/R267',b'## R266' not in nb and b'## R267' not in nb)
sep=b'' if a.endswith(b'\n') else b'\n'
na=a+sep+seg.rstrip(b'\n')+b'\n'
ck('C7 新归档 CR 仍 2952',na.count(b'\r')==2952,na.count(b'\r'))
stamp=time.strftime('%Y%m%d_%H%M%S')
for path,data,tag in ((p_board,b,'SB'),(p_arch,a,'BA')):
    dst='R17_LEAD_BASELINE/%s.before_r275_arch_%s_%s.bak'%(os.path.basename(path),tag,stamp)
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(data)
open(p_board,'wb').write(nb); open(p_arch,'wb').write(na)
x=open(p_board,'rb').read(); y=open(p_arch,'rb').read()
ck('C8 回读 board CR=0 行数<=300',x.count(b'\r')==0 and x.count(b'\n')<=300,x.count(b'\n'))
ck('C9 回读 archive CR=2952',y.count(b'\r')==2952,y.count(b'\r'))
print('board lines',x.count(b'\n'),'bytes',len(x),'sha',hashlib.sha256(x).hexdigest()[:16])
print('arch  lines',y.count(b'\n'),'bytes',len(y),'sha',hashlib.sha256(y).hexdigest()[:16])
