import sys,re,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody,fbody_tbl
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
def dw(va):
    if va is None: return None
    o=S.off(va)
    return struct.unpack_from('<I',S.data,o)[0] if o is not None else None
VT=0x7ed2e4
# 1) all sites writing 0x7ed2e4 to memory (relocations: search 4-byte LE constant and check instruction)
needle=struct.pack('<I',VT)
hits=[];i=0
while True:
    i=S.data.find(needle,i)
    if i<0: break
    hits.append(i); i+=1
def va_of(off):
    for s in S.secs:
        if s['raw']<=off<s['raw']+s['rs']: return s['va']+(off-s['raw'])
    return None
print("4-byte occurrences of 0x7ed2e4:",[hex(va_of(h)) for h in hits])
# map to instructions in corpus
for a,bs,mn,op in c.ins:
    if '0x7ed2e4' in op: print("  insn %x %s %s"%(a,mn,op))
# 2) 9th slot
b9=fbody_tbl(c,0x55a0b0,S)
print("slot8 0x55a0b0 insns=",len(b9), "range %x..%x"%(b9[0][0],b9[-1][0]))
for a,bs,mn,op in b9: print("   %x %s %s"%(a,mn,op))
