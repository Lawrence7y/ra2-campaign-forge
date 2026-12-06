# -*- coding: utf-8 -*-
"""R278 m26: deliberately re-pin C16_FLOORS for new section 346 + refresh C16_FLOORS_SHA256."""
import re,hashlib,os,time
P='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/check_disc.py'
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
src=open(P,encoding='utf-8',errors='replace').read()
old_sha='5935d4b9576dada714447b9ac3a5fe67e199dcdacdcfe86695a96732cf87e1f1'
assert src.count(old_sha)==1
m=re.search(r'(C16_FLOORS = \{.*?)(\n\}])?(\n\})',src,re.S)
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',src,re.S)
block=m.group(0)
assert '345: 4451' in block
bak=os.path.join(BASE,'check_disc.py.before_R291_pin_%s.bak'%time.strftime('%Y%m%d_%H%M%S'))
with open(bak,'xb') as f: f.write(open(P,'rb').read())
print('BACKUP',bak)
newblock=block.replace('    345: 4451,\n}', '    345: 4451,\n    346: 5009,\n}')
assert newblock!=block
src2=src.replace(block,newblock)
floors={int(k):int(v) for k,v in re.findall(r'(\d+):\s*(\d+)',newblock)}
norm='\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors))
newsha=hashlib.sha256(norm.encode()).hexdigest()
src2=src2.replace(old_sha,newsha)
assert len(floors)==332, len(floors)
tmp=P+'.tmp'
open(tmp,'w',encoding='utf-8',newline='').write(src2)
os.replace(tmp,P)
back=open(P,encoding='utf-8',errors='replace').read()
m2=re.search(r'C16_FLOORS = \{(.*?)\n\}',back,re.S)
fl={int(k):int(v) for k,v in re.findall(r'(\d+):\s*(\d+)',m2.group(1))}
norm2='\n'.join('%d:%d'%(k,fl[k]) for k in sorted(fl))
sha2=hashlib.sha256(norm2.encode()).hexdigest()
assert sha2 in back and fl[346]==5009 and len(fl)==332
print('PIN ok entries=%d sha=%s'%(len(fl),sha2))
