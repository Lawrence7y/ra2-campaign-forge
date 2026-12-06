"""R239 m9: object size / extent law from ctor allocation literals.
Pipeline:
 1. all E8 sites -> target map (authoritative instruction starts only)
 2. for each TD primary vtable V, find the validated mov [reg+0],V site -> enclosing function
    start F (scan back over instruction starts to the byte after the last ret)
 3. collect every call site with target == F, and for each, the nearest push imm before the
    immediately preceding call instruction (the allocator). That imm is the requested size.
 4. also compute the ctor body's own max [objreg+disp] written (lower bound on the members)
Checks
  S1 how many of 954 TDs yield a ctor F with >=1 direct caller (coverage)
  S2 of those, how many have a consistent single alloc literal across all callers
  S3 the alloc literal is >= the ctor's own max written disp + 4 (sanity of both numbers)
  S4 the alloc literal equals 0x10-aligned in the majority
Controls
  X1 take the *nearest push* regardless of an intervening call -> should over-fire (bigger)
  X2 for TDs whose ctor has no direct caller, report count (vtable-constructed only)
"""
import sys, bisect, collections
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib, capstone
src = open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
COLS=g['COLS']; CL=g['CL']; rd32=g['rd32']
names={c['td']:c['name'] for c in COLS.values()}
md1=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md1.detail=True
EM=lib.EM_STARTS; EMSET=set(EM)
def det(a):
    for ins in md1.disasm(lib.bytes_at(a,16),a,1): return ins
    return None
T0,T1=lib.TEXT_VA0,lib.TEXT_VSZ_END
blob=lib.bytes_at(T0,T1-T0)
calls=collections.defaultdict(list)
i=0
while True:
    j=blob.find(b'\xe8',i)
    if j<0 or j+5>len(blob): break
    va=T0+j
    if va in EMSET:
        rel=int.from_bytes(blob[j+1:j+5],'little',signed=True)
        calls[(va+5+rel)&0xffffffff].append(va)
    i=j+1
segr=[(raw,raw+rs,base-raw) for n,sva,vs,raw,rs,base in lib.SECS if rs]
segr.sort(); _s=[x[0] for x in segr]
def off2va(off):
    k=bisect.bisect_right(_s,off)-1
    if k<0: return None
    a,b,d=segr[k]
    return off+d if a<=off<b else None
def stores(vt):
    pat=vt.to_bytes(4,'little'); out=[]; i=0
    while True:
        i=lib.DATA.find(pat,i)
        if i<0: return out
        va=off2va(i); i+=1
        if va is None or lib.sec_of(va)!='.text': continue
        for back in range(1,9):
            ins=det(va-back)
            if ins is None or ins.size!=back+4: continue
            if not ins.mnemonic.startswith('mov') or len(ins.operands)<2: continue
            o0,o1=ins.operands[0],ins.operands[1]
            if o0.type!=capstone.x86.X86_OP_MEM or o1.type!=capstone.x86.X86_OP_IMM: continue
            if (o1.imm&0xffffffff)!=vt: continue
            out.append((ins.address,o0.mem.disp)); break
    return out
def funstart(site, back=0x700):
    lo=bisect.bisect_left(EM,site-back); hi=bisect.bisect_left(EM,site)
    st=EM[lo:hi]
    for k in range(len(st)-1,-1,-1):
        ins=lib.insn_at(st[k])
        if ins and ins[2].startswith('ret') and k+1<len(st): return st[k+1]
    return st[0] if st else None
def body_max(entry, obj):
    ins=lib.cfg(entry,limit=3000); mx=-1
    if not ins: return None
    for a,sz,mn,op in ins:
        if not mn.startswith('mov'): continue
        d=det(a)
        if d is None or len(d.operands)<1: continue
        o0=d.operands[0]
        if o0.type==capstone.x86.X86_OP_MEM and o0.mem.base and not o0.mem.index:
            if d.reg_name(o0.mem.base)==obj and o0.mem.disp>mx: mx=o0.mem.disp
    return mx
def objreg(entry):
    ins=lib.cfg(entry,limit=3000)
    for a,sz,mn,op in ins[:40]:
        if mn=='mov' and op.replace(' ','') in ('esi,ecx','edi,ecx','ebx,ecx'):
            return op.split(',')[0].strip()
    return 'ecx'
def alloc_at(site, maxback=12):
    k=bisect.bisect_left(EM,site)
    hist=[det(a) for a in reversed(EM[max(0,k-maxback):k])]
    hist=[d for d in hist if d is not None]
    for idx,d in enumerate(hist):
        if d.mnemonic=='call':
            for d2 in hist[idx+1:idx+4]:
                if d2.mnemonic=='push' and d2.operands and d2.operands[0].type==capstone.x86.X86_OP_IMM:
                    return (d2.operands[0].imm & 0xffffffff), d.address, d2.address
            return None, d.address, None
    return None, None, None
res={}
cov=0; nocall=0; nostore=0
for td,L in CL.items():
    v=[x for x in L if x[0]==0]
    if not v: continue
    ss=stores(v[0][3])
    if not ss: nostore+=1; continue
    site=ss[0][0]
    F=funstart(site)
    if F is None: continue
    cs=calls.get(F,[])
    if not cs: nocall+=1; continue
    lit=collections.Counter(); det_=[]
    for c in cs[:12]:
        v2,a1,a2=alloc_at(c)
        det_.append((c,a1,a2,v2))
        if v2 is not None: lit[v2]+=1
    O=objreg(F); bm=body_max(F,O)
    res[td]=dict(name=names[td],vt=v[0][3],runlen=v[0][2],F=F,site=site,ncall=len(cs),
                 lits=dict(lit), detail=det_, obj=O, bodymax=bm)
print('TDs %d ; stores found for %d ; no primary store %d ; ctor w/o direct caller %d'
      % (len(CL), len([1 for td,L in CL.items() if [x for x in L if x[0]==0]]), nostore, nocall))
print('covered (ctor with >=1 direct caller): %d' % len(res))
cons=[td for td,r in res.items() if len(r['lits'])==1]
print('S2 single consistent alloc literal: %d/%d' % (len(cons), len(res)))
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
ck('S1 coverage > 300', len(res)>300, '%d'%len(res))
ck('S2 consistency', len(cons)>=len(res)-10, '%d/%d'%(len(cons),len(res)))
s3=0; s3bad=[]
for td,r in res.items():
    if len(r['lits'])!=1 or r['bodymax'] is None: continue
    lit=list(r['lits'])[0]
    if lit>=r['bodymax']+4: s3+=1
    else: s3bad.append((r['name'][:30],hex(lit),hex(r['bodymax']),r['obj']))
n3=len([1 for r in res.values() if len(r['lits'])==1 and r['bodymax'] is not None])
print('S3 alloc >= bodymax+4: %d/%d bad=%s' % (s3,n3,s3bad[:5]))
ck('S3 size lower bound consistent', s3==n3, '%d/%d'%(s3,n3))
align=collections.Counter((list(r['lits'])[0]%0x10) for r in res.values() if len(r['lits'])==1)
print('S4 alloc literal % 0x10 histogram:', dict(sorted(align.items())))
print()
print('sample rows:')
for td,r in list(res.items())[:15]:
    print('  %-38s F=%08x ncall=%-2d lit=%s bodymax=%s obj=%s' %
          (r['name'][:38], r['F'], r['ncall'], {hex(k):v for k,v in r['lits'].items()},
           hex(r['bodymax']) if r['bodymax'] is not None else None, r['obj']))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
