import os,hashlib
BASE='R17_LEAD_BASELINE'
OLD='a2ca00a329ba7d9dccd98c98a7103a18948014fb94c740df2b2c655b58277dea'
NEW='0454c11d654cc8a10bfe4e1ecdf9d15fec2fb2171ddc3fcece3baf16f6c92b3e'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
p='_r160/facts_floors.py'
src=open(p,'rb').read(); old=sha(p); assert src.count(b'\r')==0
b=os.path.join(BASE,'facts_floors.py.r292b_master.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert sha(b)==old
t=src.decode('utf-8'); assert t.count(OLD)==1
open(p,'wb').write(t.replace(OLD,NEW).encode('utf-8'))
print("facts_floors.py %s -> %s"%(old[:8],sha(p)[:8]))
