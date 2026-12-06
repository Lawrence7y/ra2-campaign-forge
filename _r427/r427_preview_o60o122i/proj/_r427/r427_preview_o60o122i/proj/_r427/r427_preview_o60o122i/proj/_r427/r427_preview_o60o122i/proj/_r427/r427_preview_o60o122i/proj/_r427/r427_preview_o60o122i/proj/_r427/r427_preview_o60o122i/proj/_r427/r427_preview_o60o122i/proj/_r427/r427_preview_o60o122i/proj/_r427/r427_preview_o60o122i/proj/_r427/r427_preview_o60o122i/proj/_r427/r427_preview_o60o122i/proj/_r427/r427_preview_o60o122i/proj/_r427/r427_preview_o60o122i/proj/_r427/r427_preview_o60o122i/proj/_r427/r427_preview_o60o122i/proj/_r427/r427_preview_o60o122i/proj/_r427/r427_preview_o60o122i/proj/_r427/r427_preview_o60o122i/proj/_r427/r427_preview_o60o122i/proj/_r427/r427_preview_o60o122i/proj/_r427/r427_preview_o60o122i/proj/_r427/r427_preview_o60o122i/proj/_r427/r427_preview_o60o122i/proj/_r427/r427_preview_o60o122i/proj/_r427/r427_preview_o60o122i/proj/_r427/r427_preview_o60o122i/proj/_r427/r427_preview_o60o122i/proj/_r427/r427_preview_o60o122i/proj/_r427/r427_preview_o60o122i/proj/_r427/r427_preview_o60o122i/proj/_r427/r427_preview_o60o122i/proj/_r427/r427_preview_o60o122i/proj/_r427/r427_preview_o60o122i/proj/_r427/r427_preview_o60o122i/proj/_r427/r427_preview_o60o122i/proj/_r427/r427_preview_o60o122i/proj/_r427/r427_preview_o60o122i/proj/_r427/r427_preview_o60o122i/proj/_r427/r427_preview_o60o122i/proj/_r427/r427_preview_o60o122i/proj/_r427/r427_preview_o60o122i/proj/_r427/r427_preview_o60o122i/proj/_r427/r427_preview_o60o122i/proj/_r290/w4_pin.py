import os,hashlib,re
G='lead/next_re_20261117_r14/check_disc.py'
d=open(G,'rb').read()
print("gate before CR=%d LF=%d sha=%s"%(d.count(b'\r'),d.count(b'\n'),hashlib.sha256(d).hexdigest()[:16]))
bak='R17_LEAD_BASELINE/check_disc.py.r290pin.bak'
with open(bak,'xb') as f: f.write(d)
print("BAK",bak,len(d),hashlib.sha256(open(bak,'rb').read()).hexdigest()[:16])
s=d.decode('utf8')
old="""    357: 2633,
}"""
new="""    357: 2633,
    358: 4164,
}"""
assert s.count(old)==1
s=s.replace(old,new)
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
