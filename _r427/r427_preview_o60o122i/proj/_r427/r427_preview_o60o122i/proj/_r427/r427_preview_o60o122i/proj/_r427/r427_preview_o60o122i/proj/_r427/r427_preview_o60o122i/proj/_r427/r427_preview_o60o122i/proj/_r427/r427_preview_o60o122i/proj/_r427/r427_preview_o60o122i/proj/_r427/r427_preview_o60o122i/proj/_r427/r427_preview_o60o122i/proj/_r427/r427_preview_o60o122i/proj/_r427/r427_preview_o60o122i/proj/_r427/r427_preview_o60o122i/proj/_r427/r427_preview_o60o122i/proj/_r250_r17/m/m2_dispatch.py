"""R250 m2: real (D,K) dispatch pairs.
A dispatch site is  mov REG,[BASE+D] ... call dword ptr [REG+K]  with no intervening
write to REG.  Question: is the set of object offsets D used in dispatch exactly the
class's BCA mdisp census, and is every K/4 < runlen of the vtable recorded for that D?
That would give code-side confirmation of the RTTI interface layout (independent of
the vtbl-pointer store census of R249).
Controls: (a) shuffle mdisp inside each class -> D-match rate and bound must degrade;
(b) shift K by +0x4000 -> bound violations must explode."""
import sys, collections, random, re
R='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0,R+'/_r244_r17/m')
from m1_common import *
import lib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md = Cs(CS_ARCH_X86, CS_MODE_32)
def auf(va,n=2048):
    for name,sva,vs,raw,rs,base in lib.SECS:
        if base <= va < base+max(vs,rs):
            o=(raw-base)+(va-base); return lib.DATA[o:o+n]
    return b''
CLV=collections.defaultdict(list)
for c,vs in VTS.items():
    td=COLS[c]['td']; off=COLS[c]['mdisp']
    for v in vs:
        n=0
        while lib.sec_of(rd32(v+4*n))=='.text': n+=1
        CLV[td].append((off,v,n))
anc={}
def closure(td,seen=frozenset()):
    if td in anc: return anc[td]
    out=set()
    for r in P[td]['recs']:
        out.add(r['mdisp'] or 0)
        pt=r['ptd']
        if pt and pt in P and pt not in seen: out|=closure(pt,seen|{td})
    anc[td]=out; return out

REGS={'eax','ebx','ecx','edx','esi','edi','ebp','esp'}
def parse_mem(op):
    """return (base, disp) if op is a single memory operand [base(+disp)]"""
    m=re.fullmatch(r'(?:dword ptr )?\[(\w+)(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]',op)
    if m: return m.group(1), int(m.group(2),0) if m.group(2) else 0
    return None
def wr(reg, base, disp):
    pass
def sites_of(va, budget=2048):
    b=auf(va,budget)
    if not b: return []
    mem={}   # reg -> (base,disp) of last load from memory
    out=[]
    for a,sz,mn,op in md.disasm_lite(b,va):
        ops=op.split(', ')
        if mn=='mov' and len(ops)==2 and ops[0] in REGS:
            pm=parse_mem(ops[1])
            if pm: mem[ops[0]]=pm
            else: mem.pop(ops[0],None)
        elif mn in ('call','jmp'):
            pm=parse_mem(ops[0].split(' ptr ')[-1]) if '[' in op else None
            if pm and pm[0] in mem:
                base,disp=mem[pm[0]]
                out.append(dict(a=a,mn=mn,reg=pm[0],K=pm[1],D=disp,base=base))
            elif mn=='call':
                pass
            # a call clobbers regs; keep mem to limit scope
            if mn=='call':
                mem.pop('eax',None); mem.pop('ecx',None); mem.pop('edx',None)
        elif mn in ('lea',) and len(ops)==2 and ops[0] in REGS:
            mem.pop(ops[0],None)
        elif mn in ('add','sub','xor','and','or','inc','dec','imul','shl','shr','neg','not') and ops and ops[0] in REGS:
            mem.pop(ops[0],None)
        elif mn in ('pop',) and ops and ops[0] in REGS:
            mem.pop(ops[0],None)
        if mn in ('ret','retn','int3'): break
    return out

def census(td): return set(r['mdisp'] or 0 for r in P[td]['recs'])
def runlen_of(td, off):
    L=[x[2] for x in CLV[td] if x[0]==off]
    return max(L) if L else None

def analyze(td,label,shiftK=0,shuffle=False,seed=0):
    L=CLV[td]; sites=[]; nmeth=0
    for off,v,n in L:
        for i in range(n):
            t=rd32(v+4*i)
            if lib.sec_of(t)!='.text': continue
            nmeth+=1
            for s in sites_of(t): s['slot']=(off,i); s['tgt']=t; sites.append(s)
    cen=census(td)
    if shuffle:
        rr=random.Random(seed); vals=sorted(cen); shuffled=vals[:]; rr.shuffle(shuffled)
        cen=set(shuffled)
    Dc=collections.Counter(s['D'] for s in sites)
    inD=[s for s in sites if s['D'] in cen]
    viol=[];ok=0;noR=0
    for s in inD:
        R_=runlen_of(td,s['D'])
        if R_ is None: noR+=1; continue
        if s['K']//4 + shiftK//4 < R_: ok+=1
        else: viol.append(s)
    print('%-16s methods=%4d sites=%5d  D in census %4d (%.1f%%)  distinct D %2d  bound ok=%d viol=%d noRunlen=%d'
          % (label,nmeth,len(sites),len(inD),100.0*len(inD)/max(1,len(sites)),len(Dc),ok,len(viol),noR))
    return sites,cen,Dc

for nmz in ('.?AVAircraftClass@@','.?AVTechnoClass@@','.?AVUnitClass@@','.?AVInfantryClass@@'):
    td=[t for t in P if nm(t)==nmz][0]
    s,cen,Dc=analyze(td,nmz[:16])
    print('    D hist:',[(hex(k),v) for k,v in Dc.most_common(8)])
    analyze(td,nmz[:16]+'/shuf',shuffle=True,seed=250)
    analyze(td,nmz[:16]+'/K+4000',shiftK=0x4000)
