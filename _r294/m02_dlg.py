import sys,re,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,window,fbody,fbody_tbl
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
# 1) who calls 0x55dacb / is it in LoadOptionsClass neighborhood
prev=[t for t in (0x559d60,0x559e40,0x559eb0,0x559ed0,0x55a050,0x55a070,0x55a090,0x55a0d0) if t<0x55dacb]
print('slot addr max below 0x55dacb =',hex(max(prev)))
# 2) function starts between 0x55a149 and 0x55dacb : list entry points (targets of call) to see class method density
tg=sorted(t for t in c.tgt if 0x55a000<=t<0x55e000)
print('call/jmp targets in 0x55a000..0x55e000:',len(tg))
print([hex(t) for t in tg][:40])
# 3) 0x55dacb body full
body=fbody_tbl(c,0x55dacb,S)
print('body 0x55dacb insns=',len(body),'range',hex(body[0][0]),hex(body[-1][0]))
lits=S.literals(0,0,[(a,mn,op) for a,bs,mn,op in body])
print('literals:',[(hex(a),t) for a,va,t in lits])
print('mode refs in body:')
for a,bs,mn,op in body:
    if '0xa8b238' in op: print('   %x %s %s'%(a,mn,op))
# 4) callees
callees=sorted({int(op,16) for a,bs,mn,op in body if mn=='call' and re.match(r'^0x[0-9a-f]+$',op)})
print('callees:',[hex(x) for x in callees])
# 5) vtable 0x7ed2e4 index: does the class have more than 8 slots -> next dwords after slot7
o=S.off(0x7ed2e4)
print('8..12 dwords:',[hex(struct.unpack_from("<I",S.data,o+4*k)[0]) for k in range(8,12)])
print('RESULT %d PASS / %d FAIL'%(len(P),len(F)))
