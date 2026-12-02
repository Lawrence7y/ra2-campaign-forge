import os,hashlib
BASE='R17_LEAD_BASELINE'
OLD='0454c11d654cc8a10bfe4e1ecdf9d15fec2fb2171ddc3fcece3baf16f6c92b3e'
NEW='296395a052c9ba3d7da6e408ad761f65692d09760a8d7c2dc00c350cbee5bfe5'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
p='_r160/facts_floors.py'
src=open(p,'rb').read(); old=sha(p); assert src.count(b'\r')==0
b=os.path.join(BASE,'facts_floors.py.r293_master.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert sha(b)==old
t=src.decode('utf-8'); assert t.count(OLD)==1
open(p,'wb').write(t.replace(OLD,NEW).encode('utf-8'))
print("facts_floors.py %s -> %s"%(old[:8],sha(p)[:8]))
