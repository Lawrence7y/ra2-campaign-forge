import os,hashlib,datetime,re
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead/next_re_20261117_r14')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
B=os.path.join(TIER,'STATUS_BOARD.md'); A=os.path.join(TIER,'BOARD_ARCHIVE.md')
b=open(B,encoding='utf-8',newline='').read()
bsha=hashlib.sha256(b.encode()).hexdigest(); print('board lines',b.count('\n'),'sha',bsha[:12],'CR',b.count('\r'))
lines=b.split('\n')
idx=[i for i,l in enumerate(lines) if l.startswith('## ')]
print('section starts',idx[:4],'total sections',len(idx))
assert len(idx)>=3
cut=idx[2]                       # move sections idx[0]..idx[2)-1
moved='\n'.join(lines[idx[0]:cut])+'\n'
rest='\n'.join(lines[:idx[0]]+lines[cut:])
print('moved bytes',len(moved.encode()),'rest lines',rest.count('\n'))
ab=open(A,'rb').read(); asha=hashlib.sha256(ab).hexdigest(); acr=ab.count(b'\r')
print('archive sha',asha[:12],'bytes',len(ab),'CR',acr)
stamp=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
for p,content in ((B,rest.encode('utf-8')),(A,ab+(('\n'+moved).encode('utf-8')))):
    old=open(p,'rb').read()
    dst=os.path.join(BASE,os.path.basename(p)+'.before_r263_arch_%s.bak'%stamp)
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(old)
    assert hashlib.sha256(open(dst,'rb').read()).hexdigest()==hashlib.sha256(old).hexdigest()
    open(p,'wb').write(content)
nb=open(B,'rb').read(); na=open(A,'rb').read()
print('after: board lines',nb.count(b'\n'),'CR',nb.count(b'\r'),'sha',hashlib.sha256(nb).hexdigest()[:12])
print('after: archive bytes',len(na),'CR',na.count(b'\r'),'LF',na.count(b'\n'),'sha',hashlib.sha256(na).hexdigest()[:12])
print('assert CR archive unchanged:',na.count(b'\r')==acr,' CR board 0:',nb.count(b'\r')==0)
