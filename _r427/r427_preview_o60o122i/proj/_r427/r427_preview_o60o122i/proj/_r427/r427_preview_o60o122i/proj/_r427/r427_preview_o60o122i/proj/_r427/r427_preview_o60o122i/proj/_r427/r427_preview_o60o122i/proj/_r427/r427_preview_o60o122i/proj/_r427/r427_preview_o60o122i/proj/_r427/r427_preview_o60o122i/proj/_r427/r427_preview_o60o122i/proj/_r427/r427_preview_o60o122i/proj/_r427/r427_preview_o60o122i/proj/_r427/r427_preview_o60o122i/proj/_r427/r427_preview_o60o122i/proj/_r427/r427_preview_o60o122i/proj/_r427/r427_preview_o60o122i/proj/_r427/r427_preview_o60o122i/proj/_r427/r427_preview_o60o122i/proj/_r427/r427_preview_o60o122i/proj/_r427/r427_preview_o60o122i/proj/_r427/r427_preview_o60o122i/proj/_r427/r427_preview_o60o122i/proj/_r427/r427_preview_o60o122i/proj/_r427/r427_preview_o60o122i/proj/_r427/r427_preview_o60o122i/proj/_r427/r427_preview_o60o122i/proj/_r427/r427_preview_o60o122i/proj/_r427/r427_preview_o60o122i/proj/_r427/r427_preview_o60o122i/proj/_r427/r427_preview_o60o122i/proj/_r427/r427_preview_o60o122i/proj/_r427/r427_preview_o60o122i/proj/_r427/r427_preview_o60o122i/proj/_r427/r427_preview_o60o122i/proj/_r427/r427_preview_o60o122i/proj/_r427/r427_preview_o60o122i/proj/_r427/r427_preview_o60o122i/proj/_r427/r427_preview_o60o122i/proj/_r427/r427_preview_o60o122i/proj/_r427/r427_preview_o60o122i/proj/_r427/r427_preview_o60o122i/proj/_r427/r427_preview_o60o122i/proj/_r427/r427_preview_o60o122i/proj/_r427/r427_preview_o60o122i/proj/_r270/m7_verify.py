# -*- coding: utf-8 -*-
# 主会话独立复算：等价类 + 槽平移 + 步长 + 0x8610b4 闭式
import pefile,struct,math,hashlib,random
from collections import defaultdict, Counter
from capstone import *
from capstone.x86 import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
def rd(va,n):
    o=r2o(va); return data[o:o+n] if o is not None else b''
print("sha256:",hashlib.sha256(data).hexdigest())
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
DL,DH=0x7e1000,0xc00000
def parse(entry,end,cap=0x4000):
    o=r2o(entry); ins=[]
    for i in md.disasm(data[o:o+min(end-entry,cap)],entry):
        ins.append(i)
        if i.mnemonic.startswith('ret'): break
    return ins
def sig(ins, erase=True):
    tok=[]
    for i in ins:
        t=[i.mnemonic]
        for op in i.operands:
            if op.type==X86_OP_MEM:
                m=op.mem
                if m.base==0 and m.index==0 and DL<=m.disp<DH and erase: t.append('D')
                else: t.append('M%x/%x/%d/%x'%(m.base,m.index,m.scale,m.disp))
            elif op.type==X86_OP_IMM:
                v=op.imm
                if erase and DL<=v<DH: t.append('D')
                elif 0x401000<=v<0x7e1000: t.append('K%x'%v)
                else: t.append('I%x'%v)
            elif op.type==X86_OP_REG: t.append('R%d'%op.reg)
            else: t.append('?')
        tok.append(' '.join(t))
    return hashlib.sha256('|'.join(tok).encode()).hexdigest()[:16]
def slots(ins):
    w=[]
    for i in ins:
        if not i.operands: continue
        d=i.operands[0]
        if d.type==X86_OP_MEM and d.mem.base==0 and d.mem.index==0 and DL<=d.mem.disp<DH:
            m=i.mnemonic
            if m.startswith(('fst','fist')) or m in ('mov','movl','movd','movq'): w.append(d.mem.disp)
    return w
cache={}
def get(k):
    if k not in cache:
        s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
        cache[k]=(parse(s,e),sig(parse(s,e)),slots(parse(s,e)),s)
    return cache[k]
cls=defaultdict(list)
for k in range(1,tbln): cls[get(k)[1]].append(k)
print("A1 distinct classes:",len(cls))
sizes=sorted(((len(v),h) for h,v in cls.items()),reverse=True)
cov=0; need=0
for c,h in sizes:
    cov+=c; need+=1
    if cov>=0.90*(tbln-1): break
print("classes to cover 90%%: %d (covered %d)"%(need,cov))
print("singleton classes:",sum(1 for c,_ in sizes if c==1))
print("top11 classes:")
for c,h in sizes[:11]:
    mem=cls[h]; print("  n=%3d nins=%2d hash=%s idx %s ... (total %d)"%(c,len(get(mem[0])[0]),h,mem[:10],len(mem)))
# A3 constant translation for top3
print("=== A3 slot translation constancy (top3) ===")
for c,h in sizes[:3]:
    mem=cls[h]; base=get(mem[0])[2]
    diffs=set()
    for m in mem:
        s=get(m)[2]
        if len(s)!=len(base): diffs.add('LENMISMATCH'); continue
        diffs.add(tuple(x-y for x,y in zip(s,base)))
    print("  class n=%d nslots=%d distinct-translation=%d -> %s"%(c,len(base),len(diffs),list(diffs)[:2]))
# A4 step histogram
print("=== A4 index step histogram (top class) ===")
mem=cls[sizes[0][1]]
h=Counter(b-a for a,b in zip(mem,mem[1:]))
print("  members:",len(mem)," step hist top:",h.most_common(6))
# A7 helper calls
print("=== A7 calls to 4cad50/4cade0/7c5f00 from ctor funcs ===")
cnt=Counter(); where=defaultdict(list)
for k in range(1,tbln):
    for i in get(k)[0]:
        if i.mnemonic=='call' and i.operands and i.operands[0].type==X86_OP_IMM:
            t=i.operands[0].imm
            if t in (0x4cad50,0x4cade0,0x7c5f00): cnt[hex(t)]+=1; where[hex(t)].append((k,hex(i.address)))
print("  counts:",dict(cnt))
for t,v in where.items(): print("   %s -> %d sites, first 10 %s"%(t,len(v),v[:10]))
# N1 random classes
random.seed(270); pick=random.sample(range(1,tbln),20)
print("=== N1 random 20 classes ===",[ (k,len(cls[get(k)[1]])) for k in pick])
# N2 no-erase
cls2=defaultdict(list)
for k in range(1,tbln):
    s=E[k]; e=E[k+1] if k+1<tbln else 0x816000
    cls2[sig(parse(s,e),erase=False)].append(k)
print("=== N2 classes without erasing:",len(cls2))
# A6 slot census
allslots=Counter()
for k in range(1,tbln):
    for s in get(k)[2]: allslots[s]+=1
print("=== A6 distinct global write slots:",len(allslots)," total writes:",sum(allslots.values()))
pages=defaultdict(list)
for s in allslots: pages[s&0xffffff00].append(s)
print("  pages:",len(pages))
for p in sorted(pages):
    if len(pages[p])>=20:
        owners=sorted({k for k in range(1,tbln) if any(s&0xffffff00==p for s in get(k)[2])})
        print("   page 0x%08x nslots=%3d idx %d..%d"%(p,len(pages[p]),owners[0],owners[-1]))
