#!/usr/bin/env python3
# R283 main m9 (fast): single linear pass of .text with detail decode in 64KB chunks (OOM-safe).
# Records, for every `mov dword[r+K], <vtableVA>`: addr, normalised root reg, normalised disp,
# imm, class name, mdisp. Alias folding: lea r,[b+K] with base = a tracked object register.
# Then cuts co-install blocks = maximal same-class + same-root runs, and tests three laws.
import sys, struct, collections, bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB, TVS = 0x401000, 0x3df38d
TOFF=sec_of(TB)[1]; TEXT=B[TOFF:TOFF+TVS]
def in_text(v): return v is not None and TB<=v<TB+TVS
def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

COLS=[]
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x13,4):
        if dw(va)!=0: continue
        nm=tdn(dw(va+0xc))
        if nm: COLS.append((va,dw(va+4),nm,dw(va+0x10)))
CS={c[0] for c in COLS}
VT={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in CS:
            nv=dw(va+4)
            if in_text(nv): VT[va+4]=(v,dw(v+4),tdn(dw(v+0xc)))
CHDS={c[3] for c in COLS if c[3] is not None}
CLSVIEW=collections.defaultdict(set)
for vt,(c,m,nm) in VT.items():
    if nm: CLSVIEW[nm].add(m)
print('== census ==  COL=%d (1216)  vtable=%d (1214)  distinct_CHD=%d (954)'%(len(COLS),len(VT),len(CHDS)))

# ---------- BCD histogram over UNIQUE CHDs
def chd_entries(chd):
    n=dw(chd+8); arr=dw(chd+0xc)
    if n is None or arr is None or not (1<=n<=4096): return []
    out=[]
    for i in range(n):
        p=dw(arr+4*i)
        if p is None: break
        out.append((p, tdn(dw(p)), dw(p+8)))
    return out
mdh=collections.Counter(); nslots=0; per=collections.Counter()
for chd in CHDS:
    e=chd_entries(chd); per[len(e)]+=1
    for p,nm,md in e:
        nslots+=1; mdh[md]+=1
print('\n== BCD census over %d unique CHDs ==' % len(CHDS))
print('BCD slots=%d   (baseline 2615)' % nslots)
print('entries-per-CHD hist: %s' % dict(sorted(per.items())))
print('mdisp==0x5518 slots=%d   mdisp==0x5510 slots=%d' % (mdh.get(0x5518,0), mdh.get(0x5510,0)))
big=[(m,c) for m,c in sorted(mdh.items()) if m is not None and m>0x1000]
print('distinct mdisp>0x1000: %d -> %s' % (len(big),[(hex(m),c) for m,c in big]))
print('full mdisp histogram: %s' % [(hex(m),c) for m,c in sorted(mdh.items()) if m is not None])

# ---------- single linear pass
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
recs=[]          # (addr, root, disp, imm, cls, mdisp)
callset=set()
CH=0x10000; pos=0; N=len(TEXT)
alias={}
while pos<N:
    blk=TEXT[pos:pos+CH]
    # lite pass for call targets (cheap)
    for addr,size,mnem,op in lite.disasm_lite(blk, TB+pos):
        if mnem=='call' and op.startswith('0x'):
            t=int(op,16)
            if in_text(t): callset.add(t)
    alias.clear()
    for ins in det.disasm(blk, TB+pos):
        m=ins.mnemonic; ops=ins.operands
        if m=='lea' and len(ops)==2 and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_MEM \
           and ops[1].mem.base!=0 and ops[1].mem.index==0:
            src=ins.reg_name(ops[1].mem.base)
            root,k=alias.get(src,(src,0))
            alias[ins.reg_name(ops[0].reg)]=(root,(k+(ops[1].mem.disp & 0xffffffff))&0xffffffff)
            continue
        if len(ops)==2 and ops[0].type==X86_OP_MEM and ops[1].type==X86_OP_IMM and ops[1].imm in VT \
           and ops[0].mem.base!=0 and ops[0].mem.index==0:
            bn=ins.reg_name(ops[0].mem.base)
            root,k=alias.get(bn,(bn,0))
            disp=(k+(ops[0].mem.disp & 0xffffffff))&0xffffffff
            imm=ops[1].imm
            recs.append((ins.address, root, disp, imm, VT[imm][2], VT[imm][1]))
            continue
        if ops and ops[0].type==X86_OP_REG and m not in ('cmp','test','push'):
            nm=ins.reg_name(ops[0].reg)
            alias.pop(nm,None)
    pos+=CH
print('\n== linear pass ==  vptr stores recorded=%d  (C7 baseline 5731)' % len(recs))
print('call targets=%d' % len(callset))

VS=set()
for vt in VT:
    for k in range(300):
        s=dw(vt+4*k)
        if not in_text(s): break
        VS.add(s)
ENTRIES=sorted(callset|VS|{TB})
def entry_of(a):
    k=bisect.bisect_right(ENTRIES,a)-1
    return ENTRIES[k] if k>=0 else TB
for r in recs: pass
recs_s=sorted(recs)
FUNC=collections.defaultdict(list)
for t in recs_s: FUNC[entry_of(t[0])].append(t)

def blocks(lst):
    out=[]; cur=[]
    for t in lst:
        if cur and t[4]==cur[-1][4] and t[1]==cur[-1][1]: cur.append(t)
        else:
            if len(cur)>=2: out.append(cur)
            cur=[t]
    if len(cur)>=2: out.append(cur)
    return out

stat=collections.Counter(); asc_v=[]; full_v=[]; lawful=[]
for f,lst in sorted(FUNC.items()):
    for blk in blocks(lst):
        cls=blk[0][4]; root=blk[0][1]; mds=[t[5] for t in blk]
        stat['blocks']+=1
        asc=(mds==sorted(mds) and len(set(mds))==len(mds))
        stat['asc_ok' if asc else 'asc_viol']+=1
        if not asc: asc_v.append((f,root,cls,mds,[hex(t[0]) for t in blk]))
        if cls is None: stat['noclass']+=1; continue
        full=(set(mds)==CLSVIEW[cls])
        stat['full_ok' if full else 'full_viol']+=1
        if not full: full_v.append((f,root,cls,mds,sorted(CLSVIEW[cls])))
        if asc and full: lawful.append((f,root,cls,mds))

print('\n== co-install block law (lea-normalised, single pass) ==')
for k in sorted(stat): print('  %-12s %d'%(k,stat[k]))
print('\nASCENDING violations=%d' % len(asc_v))
for x in asc_v[:12]: print('   func 0x%x root=%-4s cls=%s mds=%s'%(x[0],x[1],x[2],x[3]))
print('\nFULL-SET violations=%d' % len(full_v))
for x in full_v[:12]: print('   func 0x%x root=%-4s cls=%s run=%s class=%s'%(x[0],x[1],x[2],x[3],x[4]))
print('\nLAWFUL blocks=%d' % len(lawful))
print('\n== positive control: three AircraftClass install functions ==')
for f in (0x413d20,0x414080,0x41b430):
    for blk in blocks(sorted(FUNC.get(f,[]))):
        print('  func 0x%x root=%-4s cls=%-28s mds=%s sites=%s'%(f,blk[0][1],blk[0][4],[t[5] for t in blk],[hex(t[0]) for t in blk]))
print('\n== negative controls ==')
if lawful:
    f,root,cls,mds=lawful[0]
    blk=[b for b in blocks(sorted(FUNC[f])) if b[0][4]==cls and b[0][1]==root][0]
    def chk(seq):
        ms=[t[5] for t in seq]
        return dict(asc=(ms==sorted(ms) and len(set(ms))==len(ms)), full=set(ms)==CLSVIEW[cls])
    print('  base: func 0x%x root=%s cls=%s mds=%s'%(f,root,cls,mds))
    print('  NEG1 reversed  ->', chk(list(reversed(blk))), '(asc must be False)')
    print('  NEG2 drop last ->', chk(blk[:-1]), '(full must be False)')
    print('  NEG3 dup first ->', chk([blk[0]]+blk), '(asc must be False)')
