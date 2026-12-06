#!/usr/bin/env python3
# R284 m15: main-session recalc of both exec cards (#1044 wave2 range, #1045 container members).
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
EXE='ra2bench/gamemd.exe'; IB=0x400000
d=open(EXE,'rb').read()
peoff=struct.unpack_from('<I',d,0x3C)[0]
nsec=struct.unpack_from('<H',d,peoff+6)[0]; optsz=struct.unpack_from('<H',d,peoff+20)[0]; opt=peoff+24
secs=[]
for i in range(nsec):
    o=opt+optsz+i*40
    nm=d[o:o+8].rstrip(b'\0').decode(); vsz,va,rsz,roff=struct.unpack_from('<IIII',d,o+8)
    secs.append((nm,va,vsz,roff,rsz))
def va2off(va):
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return roff+(rva-sva)
    return None
def sec(va):
    if va2off(va) is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return nm
def dw(va):
    o=va2off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
def cstr(va,n=96):
    o=va2off(va)
    if o is None: return None
    try: return d[o:o+n].split(b'\0')[0].decode('ascii')
    except: return None
def rtti(vt):
    if vt is None: return None
    col=dw(vt-4)
    if col is None or sec(col)!='.rdata': return None
    ptd=dw(col+12)
    if not ptd or not sec(ptd+8): return None
    return cstr(ptd+8,64)
CHK=[]
def chk(t,c,dt=''):
    CHK.append((t,bool(c))); print(("PASS " if c else "FAIL ")+t+(" | "+dt if dt else ""))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
def imm1(x):
    for op in x.operands:
        if op.type==X86_OP_IMM: return op.imm
    return None
def mem0(x):
    if x.operands and x.operands[0].type==X86_OP_MEM: return x.operands[0].mem
    return None
print("sha256",hashlib.sha256(d).hexdigest())
# ---- A: window 0x533360..0x533c60 ----
S,E=0x533360,0x533c60
ins=list(md.disasm(d[va2off(S):va2off(E)],S))
print("=== A: window insns",len(ins))
chk("A1 window bytes 2304",E-S==2304,str(E-S))
chk("A2 window insn count 715",len(ins)==715,str(len(ins)))
alloc=[x for x in ins if x.mnemonic=='call' and imm1(x)==0x7c8e17]
ins780=[x for x in ins if x.mnemonic=='call' and imm1(x)==0x538780]
print("  call 0x7c8e17 %d  call 0x538780 %d"%(len(alloc),len(ins780)))
chk("A3 alloc==47",len(alloc)==47,str(len(alloc)))
chk("A4 insert==47",len(ins780)==47,str(len(ins780)))
chk("A5 alloc==insert",len(alloc)==len(ins780))
# ctor census in window
ctors={}
for i,x in enumerate(ins):
    if x.mnemonic=='push':
        v=imm1(x)
        if v is not None and v<0x100:
            for k in range(i+1,min(i+4,len(ins))):
                if ins[k].mnemonic=='call':
                    t=imm1(ins[k])
                    if t and sec(t)=='.text' and t!=0x7c8e17:
                        ctors.setdefault(t,[]).append(v)
                    break
print("  ctor->ids:",{hex(k):v for k,v in ctors.items()})
chk("A6 ctor set == 9",len(ctors)==9,str([hex(k) for k in ctors]))
exp={0x535c00:[6,7,8,9,10],0x535fc0:list(range(1,11)),0x5360b0:list(range(1,11)),0x5361a0:list(range(1,11)),0x536290:list(range(1,9))}
OK=all(ctors.get(k)==v for k,v in exp.items())
chk("A7 five id groups match card",OK,str({hex(k):ctors.get(k) for k in exp}))
tail=[0x537b40,0x537dd0,0x537e70,0x537f10]
chk("A8 four tail ctors present with no push imm",all(t in ctors and ctors[t]==[] for t in tail),str({hex(t):ctors.get(t) for t in tail}))
# ---- B: four member functions ----
FUNCS=[(0x538780,0x5387b5),(0x5387d0,0x53888d),(0x5388a0,0x538923),(0x538980,0x5389a9)]
names=['0x538780','0x5387d0','0x5388a0','0x538980']
for (a,b),nm in zip(FUNCS,names):
    body=list(md.disasm(d[va2off(a):va2off(b)],a))
    rets=[x for x in body if x.mnemonic.startswith('ret')]
    print("=== B: %s [%08x,%08x) insns=%d last=%08x ret=%s"%(nm,a,b,len(body),body[-1].address,[hex(x.address) for x in rets]))
    exp_n={0x538780:25,0x5387d0:74,0x5388a0:54,0x538980:22}[a]
    chk("B%s insn=%d"%(nm,exp_n),len(body)==exp_n,str(len(body)))
    chk("B%s single trailing ret"%nm,len(rets)==1 and rets[0].address==body[-1].address,str([hex(x.address) for x in rets]))
    # field census
    rd={}; wr={}
    for x in body:
        for i,op in enumerate(x.operands):
            if op.type==X86_OP_MEM and op.mem.base and x.reg_name(op.mem.base) in ('esi','ebx') and op.mem.index==0:
                key=(x.reg_name(op.mem.base),op.mem.disp)
                if i==0 and x.mnemonic in ('mov','movzx','movsx'): wr[key]=wr.get(key,0)+1
                elif i==1 or (i==0 and x.mnemonic not in ('mov','movzx','movsx')): rd[key]=rd.get(key,0)+1
    print("   writes:",sorted(("%s+0x%x"%(k[0],k[1]),v) for k,v in wr.items()))
    print("   reads :",sorted(("%s+0x%x"%(k[0],k[1]),v) for k,v in rd.items()))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
