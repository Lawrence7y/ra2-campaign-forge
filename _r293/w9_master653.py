import os,hashlib,re
BASE='R17_LEAD_BASELINE'
p='_r160/facts_floors.py'
def sha(x): return hashlib.sha256(open(x,'rb').read()).hexdigest()
t=open(p,encoding='utf-8').read()
m=re.search(r"MASTER_SHA256 = '(\w{64})'",t)
OLD=m.group(1)
import subprocess
r=subprocess.run(['python3',p],capture_output=True,text=True)
NEW=re.search(r'D9 master pin: (\w{64})',r.stdout).group(1)
src=open(p,'rb').read(); old=sha(p)
b=os.path.join(BASE,'facts_floors.py.r293c_master.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert sha(b)==old
assert t.count(OLD)==1
open(p,'wb').write(t.replace(OLD,NEW).encode('utf-8'))
print("master %s -> %s ; facts_floors.py %s -> %s"%(OLD[:8],NEW[:8],old[:8],sha(p)[:8]))
