# -*- coding: utf-8 -*-
"""R275: 在看板 R275 段落里补 C16 重钉一条（其余逐字节不动）。"""
import os,hashlib,time
p='lead/next_re_20261117_r14/STATUS_BOARD.md'
BASE='R17_LEAD_BASELINE'
old=open(p,'rb').read()
def ck(n,c,d=''): print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else '')); assert c,n+str(d)
ck('N0 CR=0',old.count(b'\r')==0)
ck('N1 行数 222',old.count(b'\n')==222,old.count(b'\n'))
t=old.decode('utf-8')
a='gate_runner LEDGER 同步；facts_floors exit 0（D0..D10 全 PASS）、gate_runner G1/G2/G3 全 ok；check_disc exit 0 FAIL 0。'
assert t.count(a)==1,t.count(a)
b=('gate_runner LEDGER 同步；C16_FLOORS 补钉新节 319（306 → **307 节**，C16_FLOORS_SHA256 71df71ef… → **d3e8375b…**，正控「旧表重算 sha == 旧钉值」先 PASS 再写）；'
   'facts_floors exit 0（D0..D10 全 PASS）、gate_runner G1/G2/G3 全 ok（G3e 307 节同值）；check_disc exit 0 FAIL 0（C20 三方台账路径 ok = V637）。')
t2=t.replace(a,b)
assert '\r' not in b
nb=t2.encode('utf-8')
ck('N2 CR=0 且行数不变',nb.count(b'\r')==0 and nb.count(b'\n')==old.count(b'\n'),nb.count(b'\n'))
ck('N3 行数 <= 300',nb.count(b'\n')<=300)
dst='%s/STATUS_BOARD.md.before_r275_c16note_%s.bak'%(BASE,time.strftime('%Y%m%d_%H%M%S'))
fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
with os.fdopen(fd,'wb') as f: f.write(old)
open(p,'wb').write(nb)
chk=open(p,'rb').read()
ck('N4 回读含 d3e8375b',b'd3e8375b' in chk)
print('bytes',len(chk),'sha',hashlib.sha256(chk).hexdigest()[:16])
