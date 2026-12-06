import os,hashlib,re,subprocess
BASE='lead/next_re_20261117_r14/R17_LEAD_BASELINE'
p='_r160/facts_floors.py'
def sha(x): return hashlib.sha256(open(x,'rb').read()).hexdigest()
t=open(p,encoding='utf-8').read()
OLD=re.search(r"MASTER_SHA256 = '(\w{64})'",t).group(1)
r=subprocess.run(['python3',p],capture_output=True,text=True)
print(r.stdout[-1200:])
m=re.search(r'D9 master pin: (\w{64})',r.stdout)
assert m, r.stdout[-500:]+r.stderr[-800:]
NEW=m.group(1)
src=open(p,'rb').read(); old=sha(p)
b=os.path.join(BASE,'facts_floors.py.r294_master.bak')
fd=os.open(b,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
with os.fdopen(fd,'wb') as f: f.write(src)
assert sha(b)==old and t.count(OLD)==1
open(p,'wb').write(t.replace(OLD,NEW).encode('utf-8'))
print("master %s -> %s ; floors %s -> %s"%(OLD[:8],NEW[:8],old[:8],sha(p)[:8]))
