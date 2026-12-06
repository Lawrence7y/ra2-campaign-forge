import hashlib, os, re
from pathlib import Path
cp=Path('lead/next_re_20261117_r14/check_disc.py')
data=cp.read_bytes(); text=data.decode('utf8')
old_cr=data.count(b'\r')
old='    726: 2580,\n}'; new='    726: 2580,\n    727: 1560,\n}'
assert old in text and '    727:' not in text
text=text.replace(old,new,1)
m=re.search(r'C16_FLOORS = \{(.*?)\n\}',text,re.S)
floors={int(a):int(b) for a,b in re.findall(r'(\d+):\s*(\d+),',m.group(1))}
assert len(floors)==714 and floors[727]==1560
norm='\n'.join('%d:%d'%(k,floors[k]) for k in sorted(floors))
newsha=hashlib.sha256(norm.encode()).hexdigest()
pat=re.compile(r"C16_FLOORS_SHA256 = '[0-9a-f]{64}'")
assert len(pat.findall(text))==1
text=pat.sub("C16_FLOORS_SHA256 = '"+newsha+"'",text,count=1)
out=text.encode('utf8')
assert out.count(b'\r')==old_cr
tmp=cp.with_suffix('.r439c16tmp')
with tmp.open('wb') as f: f.write(out); f.flush(); os.fsync(f.fileno())
os.replace(tmp,cp)
rb=cp.read_bytes(); assert rb==out
print('C16 write OK floors',len(floors),'sha',newsha,'cr',old_cr)
