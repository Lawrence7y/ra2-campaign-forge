import os,hashlib,time
p='lead/GOAL_THREE_TARGETS_20261018.md'; BASE='R17_LEAD_BASELINE'
old=open(p,'rb').read()
def ck(n,c,d=''): print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else '')); assert c,n+str(d)
ck('E0 CR=337',old.count(b'\r')==337)
t=old.decode('utf-8')
a='gate_runner LEDGER 同步；facts_floors exit 0（D0..D10 全 PASS）、gate_runner G1/G2/G3 全 ok。四件套'
assert t.count(a)==1,t.count(a)
b=('gate_runner LEDGER 同步；C16_FLOORS 补钉新节 319（306 → 307 节，C16_FLOORS_SHA256 71df71ef… → d3e8375b…，正控「旧表重算 == 旧钉值」先 PASS 再写）；'
   'facts_floors exit 0（D0..D10 全 PASS）、gate_runner G1/G2/G3 全 ok（G3e 307 节同值）、check_disc exit 0 FAIL 0（C20 = V637）。四件套')
t2=t.replace(a,b)
nb=t2.encode('utf-8')
ck('E1 CR=337',nb.count(b'\r')==337)
dst='%s/GOAL_THREE_TARGETS_20261018.md.before_r275_c16_%s.bak'%(BASE,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
open(p,'wb').write(nb)
chk=open(p,'rb').read()
ck('E2 回读含 d3e8375b',chk.count(b'\r')==337 and b'd3e8375b' in chk)
print('bytes',len(chk),'sha',hashlib.sha256(chk).hexdigest()[:16])
