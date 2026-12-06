# -*- coding: utf-8 -*-
"""R227 p5：把 R14 新增节 235 钉进 C16_FLOORS 并重钉 C16_FLOORS_SHA256。"""
import os, hashlib, re
ROOT='/home/t628/projects/ra2-campaign-forge'; BASE=ROOT+'/R17_LEAD_BASELINE'
G=ROOT+'/lead/next_re_20261117_r14/check_disc.py'; RC=ROOT+'/lead/next_re_20261117_r14/R14_COMMON.md'
fails=[]
def ck(n,c,d=''):
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
def bak(path,tag):
    b=open(path,'rb').read()
    base='%s/%s.before_r227_%s'%(BASE,os.path.basename(path),tag)
    for i in range(10):
        dst=base+(('_%d'%i) if i else '')+'_20261129.bak'
        if os.path.exists(dst):
            if open(dst,'rb').read()==b: return b,dst
            continue
        fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        with os.fdopen(fd,'wb') as f: f.write(b)
        return b,dst
    raise SystemExit('bak exhausted')
txt=open(RC,'rb').read().decode()
secs=[];cur=None;buf=[]
for l in txt.split('\n'):
    m=re.match(r'^## (2\.(\d+))\b',l)
    if m:
        if cur is not None: secs.append((cur,len('\n'.join(buf).encode('utf-8'))))
        cur=int(m.group(2)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: secs.append((cur,len('\n'.join(buf).encode('utf-8'))))
d=dict(secs)
print('[实测] R14 节数=%d 末三节=%s'%(len(secs),secs[-3:]))
ck('C1 R14 末节 = 235',secs[-1][0]==235,secs[-1])
ck('C2 2.235 大小 > 9000 B',secs[-1][1]>9000,secs[-1][1])
ck('C3 2.234 仍 >= 1000 B（未被 hollowed）',d[234]>=1000,d[234])
b0,dst=bak(G,'DISC'); print('[备份]',dst)
s0=b0.decode(); h0=hashlib.sha256(b0).hexdigest()
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',s0,re.S)
tbl={}
for ln in m.group(1).split('\n'):
    ln=ln.strip()
    if not ln: continue
    k,v=ln.split(':'); tbl[int(k)]=int(v.strip().rstrip(','))
print('[前态] 已钉=%d 最大 id=%d 235in=%s'%(len(tbl),max(tbl),235 in tbl))
ck('C4 前态 226 节且 234 在', len(tbl)==226 and 234 in tbl, (len(tbl),234 in tbl))
ck('C5 前态 235 不在', 235 not in tbl)
oldsha=hashlib.sha256('\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl)).encode()).hexdigest()
pin=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",s0).group(1)
ck('C6 前态 sha 自洽（=915205b8...）',oldsha==pin and pin.startswith('915205b8'),(oldsha[:16],pin[:16]))
ck('C7 前态 234 floor == 实测 2.234 大小',tbl[234]==d[234],(tbl[234],d[234]))
if fails: print('[ABORT]',fails); raise SystemExit(1)
tbl[235]=d[235]
body='\n'+'\n'.join('    %d: %d,'%(k,tbl[k]) for k in sorted(tbl))+'\n'
newsha=hashlib.sha256('\n'.join('%d:%d'%(k,tbl[k]) for k in sorted(tbl)).encode()).hexdigest()
newm=re.search(r'C16_FLOORS = \{(.*?)\n\}',s0,re.S)
s1=s0[:newm.start(1)]+body+s0[newm.end(1):]
ck('C8 旧 pin 命中 1 次',s1.count(pin)==1)
s1=s1.replace(pin,newsha)
open(G,'wb').write(s1.encode())
back=open(G,'rb').read().decode()
m2=re.search(r'C16_FLOORS = \{(.*?)\n\}',back,re.S)
t2={}
for ln in m2.group(1).split('\n'):
    ln=ln.strip()
    if not ln: continue
    k,v=ln.split(':'); t2[int(k)]=int(v.strip().rstrip(','))
ck('C9 回读 227 节',len(t2)==227,len(t2))
ck('C10 回读 235 已钉且值正确',t2.get(235)==d[235],(t2.get(235),d[235]))
ck('C11 回读其余 226 节值不变',all(t2[k]==tbl[k] for k in tbl if k!=235))
sh2=hashlib.sha256('\n'.join('%d:%d'%(k,t2[k]) for k in sorted(t2)).encode()).hexdigest()
pin2=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",back).group(1)
ck('C12 新 pin 自洽',sh2==pin2,(sh2[:16],pin2[:16]))
print('[WROTE] C16_FLOORS %d -> %d 节, SHA %s -> %s'%(len(tbl)-1,len(t2),oldsha[:16],newsha[:16]))
print('[SUMMARY] fails=%s'%(fails if fails else 'NONE'))
