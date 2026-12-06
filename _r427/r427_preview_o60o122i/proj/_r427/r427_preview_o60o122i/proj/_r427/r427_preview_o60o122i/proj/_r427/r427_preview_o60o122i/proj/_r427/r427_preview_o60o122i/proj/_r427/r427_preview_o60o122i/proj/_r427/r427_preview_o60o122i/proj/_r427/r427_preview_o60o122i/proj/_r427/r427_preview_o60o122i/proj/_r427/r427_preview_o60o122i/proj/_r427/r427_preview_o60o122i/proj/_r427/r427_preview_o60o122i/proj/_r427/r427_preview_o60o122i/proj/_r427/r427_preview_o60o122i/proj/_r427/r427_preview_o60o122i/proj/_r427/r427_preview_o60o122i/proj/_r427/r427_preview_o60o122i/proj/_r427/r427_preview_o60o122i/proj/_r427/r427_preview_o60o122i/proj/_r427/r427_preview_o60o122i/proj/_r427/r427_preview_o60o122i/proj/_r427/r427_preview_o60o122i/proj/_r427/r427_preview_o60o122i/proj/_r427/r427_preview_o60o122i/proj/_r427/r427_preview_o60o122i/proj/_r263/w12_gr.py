import os,re,hashlib,datetime
ROOT='/home/t628/projects/ra2-campaign-forge'
P=os.path.join(ROOT,'_r161/gate_runner.py')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
old=open(P,'rb').read(); oldsha=hashlib.sha256(old).hexdigest()
src=old.decode('utf-8')
new=src.replace("LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V628', 'FACT_INDEX.tsv')",
                "LEDGER = os.path.join(TIER, 'R17_R131_FACTINDEX_V629', 'FACT_INDEX.tsv')")
assert new!=src
dst=os.path.join(BASE,'gate_runner.py.before_r263_V629_%s.bak'%datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
assert hashlib.sha256(open(dst,'rb').read()).hexdigest()==oldsha
open(P,'wb').write(new.encode('utf-8'))
print('gate_runner sha %s -> %s CR=%d'%(oldsha[:12],hashlib.sha256(new.encode()).hexdigest()[:12],new.count('\r')))
