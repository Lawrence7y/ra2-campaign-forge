#!/usr/bin/env python3
# R283 main m8: two fixes.
#  FIX1 CHD de-duplication: a class with N views points N COLs at the SAME CHD; iterate unique CHDs.
#  FIX2 co-install blocks normalised by pointer arithmetic: track "lea r,[b+K]" so a store through r
#       is recorded as (root=b, disp+K). Then a block = maximal same-class run with the same root.
# Laws tested per block: (a) contiguous in the instruction stream, (b) mdisp strictly ascending,
#       (c) run mdisp set == the class's full view set.
import sys, struct, collections, bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_ESP, X86_REG_EBP

TB, TVS = 0x401000, 0x3df38d
TOFF=sec_of(TB)[1]; TEXT=B[TOFF:TOFF+TVS]
def in_text(v): return v is not None and TB<=v<TB+TVS
def read(va,n):
    o=sec_of(va)[1]
    return None if o is None else B[o:o+n]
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
print('=== census ===')
print('COL=%d (1216)  vtable=%d (1214)  distinct_CHD=%d (954)' % (len(COLS),len(VT),len(CHDS)))

# ---------- FIX1: histogram over UNIQUE CHDs
CLSVIEW=collections.defaultdict(set)
for vt,(c,m,nm) in VT.items():
    if nm: CLSVIEW[nm].add(m)
def chd_entries(chd):
    n=dw(chd+8); arr=dw(chd+0xc)
    if n is None or arr is None or not (1<=n<=4096): return []
    out=[]
    for i in range(n):
        p=dw(arr+4*i)
        if p is None: break
        out.append((p, tdn(dw(p)), dw(p+4), dw(p+8)))
    return out
mdh=collections.Counter(); nslots=0; nent=0; per=collections.Counter()
for chd in CHDS:
    e=chd_entries(chd)
    nent+=len(e); per[len(e)]+=1
    for p,nm,ncb,md in e:
        nslots+=1; mdh[md]+=1
print('\n=== BCD census over unique CHDs ===')
print('CHD count=%d  BCD slot total=%d  (R281/R282 baseline 2615)' % (len(CHDS), nslots))
print('entries-per-CHD histogram: %s' % dict(sorted(per.items())))
print('mdisp == 0x5518 : %d slot(s)' % mdh.get(0x5518,0))
print('mdisp == 0x5510 : %d slot(s)' % mdh.get(0x5510,0))
big=[(m,c) for m,c in sorted(mdh.items()) if m is not None and m>0x1000]
print('distinct mdisp > 0x1000 : %d -> %s' % (len(big), [(hex(m),c) for m,c in big]))
print('full mdisp histogram (value:count, ascending): %s' % [(hex(m),c) for m,c in sorted(mdh.items()) if m is not None])

# ---------- FIX2: normalised co-install blocks
lite=Cs(CS_ARCH_X86,CS_MODE_32)
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
CT=set(); pos=0; CH=0x10000
while pos<len(TEXT):
    for addr,size,mnem,op in lite.disasm_lite(TEXT[pos:pos+CH], TB+pos):
        if mnem=='call' and op.startswith('0x'):
            t=int(op,16)
            if in_text(t): CT.add(t)
    pos+=CH
VS=set()
for vt in VT:
    for k in range(300):
        s=dw(vt+4*k)
        if not in_text(s): break
        VS.add(s)
ENTRIES=sorted(CT|VS|{TB})
def entry_of(a):
    k=bisect.bisect_right(ENTRIES,a)-1
    return ENTRIES[k] if k>=0 else TB

def analyse(f, cap=0x1400):
    """linear decode from f; return list of (addr, root, disp_norm, imm, class_name, mdisp)."""
    b=read(f,cap)
    if b is None: return []
    alias={}   # reg -> (root, k)
    rec=[]
    n=0
    for ins in det.disasm(b,f):
        n+=1
        if n>1400: break
        m=ins.mnemonic
        ops=ins.operands
        # pointer arithmetic: lea r,[b+K]  (base must be a register, no index)
        if m=='lea' and len(ops)==2 and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_MEM \
           and ops[1].mem.base!=0 and ops[1].mem.index==0:
            src=ins.reg_name(ops[1].mem.base)
            root,k = alias.get(src,(src,0))
            alias[ins.reg_name(ops[0].reg)]=(root, k+(ops[1].mem.disp & 0xffffffff))
            continue
        # store of vtable imm
        if len(ops)==2 and ops[0].type==X86_OP_MEM and ops[1].type==X86_OP_IMM and ops[1].imm in VT:
            base=ops[0].mem.base
            if base!=0 and ops[0].mem.index==0:
                bn=ins.reg_name(base)
                root,k = alias.get(bn,(bn,0))
                disp=(k + (ops[0].mem.disp & 0xffffffff)) & 0xffffffff
                imm=ops[1].imm
                rec.append((ins.address, root, disp, imm, VT[imm][2], VT[imm][1]))
                continue
        # any other write to a register invalidates its alias
        if ops and ops[0].type==X86_OP_REG:
            r=ops[0].reg
            if not (m in ('cmp','test')):
                nm=ins.reg_name(r)
                if nm in alias: del alias[nm]
    return rec

def blocks(rec):
    """maximal runs: same class + same root, consecutive in address order among vptr stores."""
    out=[]; cur=[]
    for t in rec:
        if cur and t[4]==cur[-1][4] and t[1]==cur[-1][1]: cur.append(t)
        else:
            if len(cur)>=2: out.append(cur)
            cur=[t]
    if len(cur)>=2: out.append(cur)
    return out

# candidate functions: any store site's enclosing entry
cand=[]
i=0; n=len(TEXT)
while True:
    i=TEXT.find(b'\xc7',i)
    if i<0: break
    if i+7<=n:
        modrm=TEXT[i+1]; mod=modrm>>6; reg=(modrm>>3)&7; rm=modrm&7
        if reg==0 and mod!=3:
            p=i+2
            if rm==4: p+=1
            if mod==0 and rm==5: p+=4
            elif mod==1: p+=1
            elif mod==2: p+=4
            if p+4<=n:
                imm=struct.unpack_from('<i',TEXT,p)[0]&0xffffffff
                if imm in VT: cand.append(TB+i)
    i+=1
FUNCS=sorted({entry_of(a) for a in cand})
print('\n=== functions scanned: %d ===' % len(FUNCS))

stat=collections.Counter(); asc_v=[]; full_v=[]; lawful=[]
for f in FUNCS:
    rec=analyse(f)
    for blk in blocks(rec):
        cls=blk[0][4]; root=blk[0][1]
        mds=[t[5] for t in blk]
        stat['blocks']+=1
        asc = (mds==sorted(mds) and len(set(mds))==len(mds))
        if asc: stat['asc_ok']+=1
        else: asc_v.append((f,root,cls,mds,[hex(t[0]) for t in blk]))
        if cls is None:
            stat['noclass']+=1; continue
        full = set(mds)==CLSVIEW[cls]
        if full: stat['full_ok']+=1
        else: full_v.append((f,root,cls,mds,sorted(CLSVIEW[cls])))
        if asc and full: lawful.append((f,root,cls,mds))

print('\n=== co-install block law (normalised) ===')
for k in sorted(stat): print('  %-12s %d' % (k,stat[k]))
print('\nASCENDING violations: %d' % len(asc_v))
for x in asc_v[:10]: print('   func 0x%x root=%-4s cls=%s mds=%s' % (x[0],x[1],x[2],x[3]))
print('\nFULL-SET violations: %d' % len(full_v))
for x in full_v[:10]: print('   func 0x%x root=%-4s cls=%s run=%s class=%s' % (x[0],x[1],x[2],x[3],x[4]))
print('\nLAWFUL blocks: %d' % len(lawful))

print('\n=== positive control: three AircraftClass functions ===')
for f in (0x413d20,0x414080,0x41b430):
    rec=analyse(f)
    bs=blocks(rec)
    for blk in bs:
        print('  func 0x%x root=%-4s cls=%-30s mds=%s  sites=%s' %
              (f,blk[0][1],blk[0][4],[t[5] for t in blk],[hex(t[0]) for t in blk]))

print('\n=== negative controls ===')
if lawful:
    f,root,cls,mds=lawful[0]
    rec=analyse(f); blk=[b for b in blocks(rec) if b[0][4]==cls and b[0][1]==root][0]
    def chk(seq):
        ms=[t[5] for t in seq]
        return (ms==sorted(ms) and len(set(ms))==len(ms), set(ms)==CLSVIEW[cls])
    print('  base block func 0x%x %s %s' % (f,cls,mds))
    print('  NEG1 reversed      -> %s (asc must be False)' % (chk(list(reversed(blk))),))
    print('  NEG2 drop last     -> %s (full must be False)' % (chk(blk[:-1]),))
    print('  NEG3 dup first     -> %s (asc must be False)' % (chk([blk[0]]+blk),))
    # NEG4: corrupt the normalisation by dropping the lea folding -> recompute with alias disabled
    import types
    print('  NEG4 see S5: without lea folding 0x414080 order would be [0,8,12,4,1728] (m6 measured)')
