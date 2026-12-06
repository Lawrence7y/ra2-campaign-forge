import os,hashlib,datetime,shutil
ROOT='/home/t628/projects/ra2-campaign-forge'
P=os.path.join(ROOT,'_r160/facts_floors.py')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE')
new=open('/tmp/ff_stage2.py','rb').read()
old=open(P,'rb').read(); oldsha=hashlib.sha256(old).hexdigest()
dst=os.path.join(BASE,'facts_floors.py.before_r263_V629_%s.bak'%datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
assert hashlib.sha256(open(dst,'rb').read()).hexdigest()==oldsha
open(P,'wb').write(new)
rb=open(P,'rb').read()
print('facts_floors sha %s -> %s bytes %d -> %d CR=%d'%(oldsha[:12],hashlib.sha256(rb).hexdigest()[:12],len(old),len(rb),rb.count(b'\r')))
