import sys,re,os,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,window,fbody,fbody_tbl
c=Corpus(); S=Strings()
VT=0x7ed2e4
slots=[0x55a0d0,0x559d60,0x559e40,0x559eb0,0x559ed0,0x55a050,0x55a070,0x55a090]
P=[];F=[]
def chk(name,cond,extra=''):
    (P if cond else F).append(name)
    print(('PASS ' if cond else 'FAIL ')+name+('  '+extra if extra else ''))
o=S.off(VT)
vals=[struct.unpack_from('<I',S.data,o+4*k)[0] for k in range(8)]
chk('vtable 0x7ed2e4 first 8 dwords == slot list',vals==slots,str([hex(v) for v in vals]))
for i,t in enumerate(slots):
    body=fbody_tbl(c,t,S)
    lits=S.literals(0,0,[(a,mn,op) for a,bs,mn,op in body])
    print('--- slot%d 0x%x  insns=%d  literals=%d'%(i,t,len(body),len(lits)))
    for a,va,s in lits: print('    %x push 0x%x = %r'%(a,va,s))
    callees=sorted({int(op,16) for a,bs,mn,op in body if mn=='call' and re.match(r'^0x[0-9a-f]+$',op)})
    print('    callees=',[hex(x) for x in callees])
print('RESULT %d PASS / %d FAIL'%(len(P),len(F)))
