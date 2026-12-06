import sys; sys.path.insert(0,'_r279')
from n_util import *
import capstone, collections
T0,T1=0x401000,0x401000+0x3df38d
MDd=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); MDd.detail=True
def stream(step=0x8000, md=None):
    va=T0
    while va<T1:
        n=min(step,T1-va); b=rd(va,n)
        if b:
            for i in (md.disasm(b,va) if md else MD.disasm(b,va)):
                yield i
        va+=n
# record base geometry
REC0=0x1544; STRIDE=0xf94; NREC=4
lo,hi=REC0, REC0+STRIDE*NREC
hist=collections.Counter(); samples=collections.defaultdict(list)
par=collections.Counter(); psamp=collections.defaultdict(list)
cnt=0
for i in stream():
    cnt+=1
    try: ops=i.operands
    except Exception: continue
    for op in ops:
        if op.type==capstone.x86.X86_OP_MEM and op.mem.base!=0 and op.mem.index==0:
            d=op.mem.disp
            if lo<=d<hi:
                ro=d-REC0; idx=ro//STRIDE; off=ro-idx*STRIDE
                hist[(idx,off)]+=1
                if len(samples[off])<3: samples[off].append((i.address,'%s %s'%(i.mnemonic,i.op_str)))
            elif 0x1598<=d<0x1598+16:
                par[d]+=1
                if len(psamp[d])<3: psamp[d].append((i.address,'%s %s'%(i.mnemonic,i.op_str)))
print('total insns streamed =',cnt)
print('=== record-absolute disp sites: %d distinct (idx,off), %d total ==='%(len(hist),sum(hist.values())))
for (idx,off),c in sorted(hist.items(), key=lambda kv:(kv[0][1],kv[0][0])):
    print('  rec[%d]+0x%03x  x%d   %s'%(idx,off,c,samples[off][:2]))
print('=== parallel dword array disp 0x1598..0x15a8 ===')
for d,c in sorted(par.items()):
    print('  0x%x x%d  %s'%(d,c,psamp[d][:3]))
# geometry check
print()
print('GEOM 0x58+75*0x34 =',hex(0x58+75*0x34),'stride4*0xf94=',hex(REC0+4*STRIDE))
