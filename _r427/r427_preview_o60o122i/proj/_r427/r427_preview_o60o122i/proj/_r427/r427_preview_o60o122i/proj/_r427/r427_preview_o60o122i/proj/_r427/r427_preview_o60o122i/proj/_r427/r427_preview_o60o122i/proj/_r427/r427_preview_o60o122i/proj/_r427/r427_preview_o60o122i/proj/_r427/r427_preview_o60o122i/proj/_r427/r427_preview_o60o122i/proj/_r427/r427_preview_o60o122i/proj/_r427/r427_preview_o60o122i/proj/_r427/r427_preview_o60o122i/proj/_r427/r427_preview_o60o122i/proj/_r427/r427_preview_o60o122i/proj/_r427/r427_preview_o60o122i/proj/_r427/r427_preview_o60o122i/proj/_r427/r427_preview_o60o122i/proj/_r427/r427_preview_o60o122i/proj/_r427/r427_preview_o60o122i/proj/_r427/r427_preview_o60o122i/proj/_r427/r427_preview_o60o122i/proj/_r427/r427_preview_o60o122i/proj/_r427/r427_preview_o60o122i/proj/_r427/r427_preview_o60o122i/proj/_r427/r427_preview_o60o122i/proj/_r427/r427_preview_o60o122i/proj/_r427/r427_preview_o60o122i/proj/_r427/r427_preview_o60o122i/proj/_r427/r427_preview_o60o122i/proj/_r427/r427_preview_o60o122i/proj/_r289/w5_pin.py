import os,hashlib,re
G='lead/next_re_20261117_r14/check_disc.py'
d=open(G,'rb').read()
print("gate CR=%d LF=%d sha=%s"%(d.count(b'\r'),d.count(b'\n'),hashlib.sha256(d).hexdigest()[:16]))
bak='R17_LEAD_BASELINE/check_disc.py.r289pin.bak'
with open(bak,'xb') as f: f.write(d)
print("BAK",bak,len(d),hashlib.sha256(open(bak,'rb').read()).hexdigest()[:16])
s=d.decode('utf8')
# 1) extend C16_FLOORS table with 355/356/357 (floor = measured bytes // 2)
old="""    354: 8114,
}"""
new="""    354: 8114,
    355: 4322,
    356: 2569,
    357: 2633,
}"""
assert s.count(old)==1, s.count(old)
s=s.replace(old,new)
# 2) recompute the pin sha from the table as the gate computes it
m=re.search(r'C16_FLOORS = \{(.*?)\n\}', s, re.S)
body=m.group(1)
pairs=[]
for line in body.strip().split('\n'):
    mm=re.match(r'\s*(\d+):\s*(\d+),\s*$', line)
    assert mm, line
    pairs.append((int(mm.group(1)),int(mm.group(2))))
norm='\n'.join('%d:%d'%(k,v) for k,v in sorted(pairs))
newsha=hashlib.sha256(norm.encode('utf8')).hexdigest()
print("entries=%d new pin sha=%s"%(len(pairs),newsha))
m2=re.search(r"C16_FLOORS_SHA256 = '([0-9a-f]{64})'", s)
assert m2
s=s.replace(m2.group(1), newsha)
open(G,'wb').write(s.encode('utf8'))
d2=open(G,'rb').read()
print("gate after CR=%d LF=%d sha=%s"%(d2.count(b'\r'),d2.count(b'\n'),hashlib.sha256(d2).hexdigest()[:16]))
