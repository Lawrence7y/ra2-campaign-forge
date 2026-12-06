# -*- coding: utf-8 -*-
"""R279: measure new R14 section 2.347 size exactly as check_disc C16 does, then pin it
and refresh C16_FLOORS_SHA256. wx-exclusive backup of check_disc.py first."""
import re,hashlib,os,time
P='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/check_disc.py'
RC='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md'
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
src=open(P,encoding='utf-8',errors='replace').read()
rc=open(RC,encoding='utf-8',errors='replace').read()
# replicate check_disc measurement
blocks={}; cur=None; buf=[]
for l in rc.split('\n'):
    m=re.match(r'^##\s+2\.(\d+)\b', l)
    if m:
        if cur is not None: blocks[cur]=len('\n'.join(buf).encode('utf-8'))
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: blocks[cur]=len('\n'.join(buf).encode('utf-8'))
sz347=blocks[347]
print('section 2.347 measured size',sz347)
m=re.search(r'C16_FLOORS = \{\n(.*?)\n\}',src,re.S)
body=m.group(1)
floors={int(k):int(v) for k,v in re.findall(r'(\d+):\s*(\d+)',body)}
print('pinned before',len(floors),'max',max(floors))
unp=sorted(set(blocks)-set(floors))
print('unpinned new sections',unp,[blocks[u] for u in unp])
assert 347 in unp and len(unp)==3, unp  # 343,344 already unpinned (at cap 2); adding 347 would make 3
old_sha=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'",src).group(1)
assert src.count(old_sha)==1
floors[347]=sz347
newlines=[]
# preserve original ordering/format: append after last entry line
lines=body.split('\n')
out=[]
inserted=False
for ln in lines:
    if ln.strip().startswith('346:'):
        out.append(ln.rstrip())
        out.append('    347: %d,'%sz347)
        inserted=True
    else:
        out.append(ln.rstrip())
assert inserted
newbody='\n'.join(out)
src2=src.replace(body,newbody)
# recompute sha over normalized table
fl2={int(k):int(v) for k,v in re.findall(r'(\d+):\s*(\d+)',newbody)}
norm='\n'.join('%d:%d'%(k,fl2[k]) for k in sorted(fl2))
newsha=hashlib.sha256(norm.encode()).hexdigest()
src2=src2.replace(old_sha,newsha)
bak=os.path.join(BASE,'check_disc.py.before_R279_pin_%s.bak'%time.strftime('%Y%m%d_%H%M%S'))
with open(bak,'xb') as f: f.write(open(P,'rb').read())
print('BACKUP',os.path.basename(bak))
tmp=P+'.tmp'
open(tmp,'w',encoding='utf-8',newline='').write(src2)
os.replace(tmp,P)
back=open(P,encoding='utf-8',errors='replace').read()
b2=re.search(r'C16_FLOORS = \{\n(.*?)\n\}',back,re.S).group(1)
fl3={int(k):int(v) for k,v in re.findall(r'(\d+):\s*(\d+)',b2)}
norm2='\n'.join('%d:%d'%(k,fl3[k]) for k in sorted(fl3))
sha2=hashlib.sha256(norm2.encode()).hexdigest()
assert sha2 in back and fl3[347]==sz347 and len(fl3)==333, (len(fl3),fl3.get(347))
print('PIN ok entries=%d floor347=%d sha=%s'%(len(fl3),fl3[347],sha2))
open('/home/t628/projects/ra2-campaign-forge/_r279_lead/w3_pin.txt','w').write(
 'section 2.347 size %d\nentries %d\nfloor347 %d\nsha %s\n'%(sz347,len(fl3),fl3[347],sha2))
