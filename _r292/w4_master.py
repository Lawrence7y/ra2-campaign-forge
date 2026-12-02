import os,hashlib,re
BASE='R17_LEAD_BASELINE'
NEW='a2ca00a329ba7d9dccd98c98a7103a18948014fb94c740df2b2c655b58277dea'
OLD='6ee70e37949a79c2aa98a6ea67df17b60ec67db33b0a0860224ccbaa35103fb5'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
p='_r160/facts_floors.py'
src=open(p,'rb').read(); old=sha(p); assert src.count(b'\r')==0
b=os.path.join(BASE,'facts_floors.py.r292_master.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert sha(b)==old
t=src.decode('utf-8')
n=t.count(OLD)
assert n==1, n
t=t.replace(OLD,NEW)
open(p,'wb').write(t.encode('utf-8'))
print("facts_floors.py %s -> %s  master %s"%(old[:8],sha(p)[:8],NEW[:8]))
