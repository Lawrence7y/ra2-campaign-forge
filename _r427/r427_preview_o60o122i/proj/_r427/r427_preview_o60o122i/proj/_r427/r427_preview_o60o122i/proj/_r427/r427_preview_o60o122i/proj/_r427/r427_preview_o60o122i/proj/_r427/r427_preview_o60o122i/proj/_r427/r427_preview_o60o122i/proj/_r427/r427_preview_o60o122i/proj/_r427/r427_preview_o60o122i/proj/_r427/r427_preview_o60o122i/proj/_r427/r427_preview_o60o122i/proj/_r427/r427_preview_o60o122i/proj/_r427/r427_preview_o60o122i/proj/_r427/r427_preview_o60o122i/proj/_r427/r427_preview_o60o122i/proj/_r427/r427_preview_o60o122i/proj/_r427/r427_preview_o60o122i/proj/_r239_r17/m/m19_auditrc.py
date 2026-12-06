"""R239 m19: session-side recompute of the two PARTIAL audit items (rule D).
P1 (=A8) the 206 non-COL blockers: how many have DWORD[q] inside .rdata/.data vs .text,
   and how many have the +8 name starting .?A (the true counter-example count).
P2 (=A11) the coverage count 11 and the literal availability inside those 11.
Controls: X1 for P1 use a wrong section test (always-true) -> must give 206/0.
"""
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib
src=open('/home/t628/projects/ra2-campaign-forge/_r237_r17/m/m3_layout.py').read().split("print('COL %d")[0]
g={'__name__':'x'}; exec(src,g)
_RD=g['rd32']; COLS=g['COLS']; CL=g['CL']; cstr=g['cstr_at']; sec_of=g['sec_of']
names={c['td']:c['name'] for c in COLS.values()}
COLofTD=collections.defaultdict(list)
for p,c in COLS.items(): COLofTD[c['td']].append(p)
P={}
for td,pv in COLofTD.items():
    v0=[p for p in pv if _RD(p+4)==0][0]
    chd=_RD(v0+0x10); num=_RD(chd+8); bca=_RD(chd+0xc)
    P[td]=dict(bca=bca,num=num,cols=sorted(pv),vals=[_RD(bca+4*i) for i in range(num)])
colset=set(COLS)
def S(td):
    d=P[td]; return set(d['cols'])|set(v for v in d['vals'] if v)
def stop(td):
    d=P[td]; s=S(td); q=d['bca']-0x18; n=0
    while n<400 and q in s: n+=1; q-=0x18
    return n,q
R=[]
def ck(t,c,e=''):
    R.append((t,bool(c),e)); print(('PASS' if c else 'FAIL'),t,e)
empt=[td for td in P if len(P[td]['cols'])==1 and stop(td)[0]==0]
noncol=[td for td in empt if stop(td)[1] not in colset]
print('empty-block %d ; of which blocker is NOT a COL record: %d' % (len(empt), len(noncol)))
sec=collections.Counter(); dotA=0; bad=[]
for td in noncol:
    q=stop(td)[1]
    v=_RD(q)
    s=sec_of(v) if v else None
    sec[s or 'null']+=1
    nm=cstr(v+8,200) if v is not None else None
    if nm and nm.startswith(b'.?A'): dotA+=1; bad.append((names[td][:30],hex(q),hex(v),nm[:40]))
print('P1 DWORD[q] section distribution:', dict(sec))
print('P1 of those, DWORD[q] inside .rdata/.data: %d/%d ; inside .text: %d ; counter-examples (+8 is .?A): %d'
      % (sec['.rdata']+sec['.data'], len(noncol), sec['.text'], dotA))
print('   counter-example list:', bad[:5])
ck('P1 in-.rdata/.data 205 + .text 1 (audit claim reproduced)', sec['.rdata']+sec['.data']==205 and sec['.text']==1,
   'rdata/data=%d text=%d'%(sec['.rdata']+sec['.data'],sec['.text']))
ck('P1 true counter-example count is 0', dotA==0, '%d'%dotA)
x1=sum(1 for td in noncol if sec_of(_RD(stop(td)[1]) or 0) is not None)
print('X1 wrong test (section != None) gives %d/206 -> the section split is real, not vacuous' % x1)
ck('X1 control separates', x1==206, '%d'%x1)
print()
# P2: recompute the 11 coverage number
import bisect
import capstone as capstone
md1=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md1.detail=True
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
def alloc_at(site, maxback=12):
    k=bisect.bisect_left(EM,site)
    hist=[det(a) for a in reversed(EM[max(0,k-maxback):k])]
    hist=[d for d in hist if d is not None]
    for idx,d in enumerate(hist):
        if d.mnemonic=='call':
            for d2 in hist[idx+1:idx+4]:
                if d2.mnemonic=='push' and d2.operands and d2.operands[0].type==capstone.x86.X86_OP_IMM:
                    return d2.operands[0].imm & 0xffffffff
            return None
    return None
cov=0; nolit=0; withlit=0; single=0; pos=0
for td,L in CL.items():
    v=[x for x in L if x[0]==0]
    if not v: continue
    ss=stores(v[0][3])
    if not ss: continue
    F=funstart(ss[0][0])
    if F is None: continue
    cs=calls.get(F,[])
    if not cs: continue
    cov+=1
    lits=collections.Counter()
    for c in cs[:12]:
        v2=alloc_at(c)
        if v2 is not None: lits[v2]+=1
    if not lits: nolit+=1
    else:
        withlit+=1
        if len(lits)==1: single+=1
        if any(k>0 for k in lits): pos+=1
print('P2 ctors with >=1 direct E8 caller: %d ; of them with ANY push-imm literal: %d ; no literal: %d'
      % (cov, withlit, nolit))
print('P2 of those with a literal: single-valued %d ; containing a positive value %d' % (single, pos))
ck('P2 coverage 11 reproduced', cov==11, '%d'%cov)
ck('P2 literal availability reproduced (5 with literal / 3 positive)', withlit==5 and pos==3, 'with=%d pos=%d'%(withlit,pos))
print('SUMMARY %d checks %d FAIL' % (len(R), sum(1 for t,o,e in R if not o)))
