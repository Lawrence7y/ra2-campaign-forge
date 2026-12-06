#!/usr/bin/env python3
# R283 main m7: independent recomputation of the two card claims + fixed co-install block law.
#  (1) RTTI mdisp histogram above 0x1000 -> claim: only 0x5518 exists (3 slots / 1 unique BCD)
#  (2) 0x5510 entries == 0
#  (3) co-install block law with BASE-REGISTER identity segmentation (fixes m6 bug)
#      block = maximal run of view stores whose *object base register* is the same and whose
#      class is the same; law: mdisp strictly ascending, and run covers the class's full view set.
# Controls: NEG1 = reverse order must violate ascending; NEG2 = drop last store must violate full-set;
#           POS  = the three AircraftClass functions from m5 must be lawful except 0x414080 order.
import sys, struct, collections, bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span

TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]
def in_text(v): return v is not None and TB <= v < TB+TVS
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

print('=== S1 census self-test ===')
print('COL=%d (expect 1216)  vtable=%d (expect 1214)  CHD=%d (expect 954)' %
      (len(COLS), len(VT), len({c[3] for c in COLS})))

# ---------- (1)(2) RTTI mdisp histogram
md_hist=collections.Counter(); bcd_uniq=set(); nbcd=0
for col,mdisp,nm,chd in COLS:
    if chd is None: continue
    n=dw(chd+8); arr=dw(chd+0xc)
    if n is None or arr is None or not (1<=n<=4096): continue
    for i in range(n):
        p=dw(arr+4*i)
        if p is None: break
        nbcd+=1
        md_hist[dw(p+8)]+=1
        bcd_uniq.add(p)
print('\n=== S2 RTTI mdisp above 0x1000 (claim: only 0x5518) ===')
print('BCD slots=%d  unique BCD objects=%d  distinct mdisp=%d' % (nbcd, len(bcd_uniq), len(md_hist)))
big=[(m,c) for m,c in sorted(md_hist.items()) if m is not None and m>0x1000]
print('mdisp > 0x1000: %d distinct value(s) -> %s' % (len(big), [(hex(m),c) for m,c in big]))
print('mdisp == 0x5510 count = %d   (claim 0)' % md_hist.get(0x5510,0))
print('mdisp == 0x5518 count = %d   (claim 3)' % md_hist.get(0x5518,0))
big_uniq={dw(p+8) for p in bcd_uniq if dw(p+8) is not None and dw(p+8)>0x1000}
print('unique BCD objects with mdisp>0x1000: %d -> %s' % (len(big_uniq), [hex(x) for x in big_uniq]))
print('top-10 mdisp by frequency: %s' % [(hex(m),c) for m,c in md_hist.most_common(10) if m is not None])

# ---------- (3) co-install block law, BASE-REGISTER segmented
# collect C7 /0 stores whose imm is a vtable VA, plus the base register name, via capstone on windows
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
# raw byte scan for candidate C7 /0 (cheap), then decode a small window around each hit
cand=[]
i=0; n=len(TEXT)
while True:
    i=TEXT.find(b'\xc7', i)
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
print('\n=== S3 candidate vptr stores: %d (R282 baseline 5731) ===' % len(cand))

# decode precisely: for each candidate walk back up to 15 bytes to find an instruction boundary
def decode_at(va, back=15):
    for k in range(back,-1,-1):
        st=va-k
        if not in_text(st): continue
        b=read(st, k+16)
        insns=list(det.disasm(b, st))
        for ins in insns:
            if ins.address==va: return ins
            if ins.address>va: break
    return None

store=[]
for va in cand:
    ins=decode_at(va)
    if ins is None: continue
    if len(ins.operands)!=2: continue
    o0,o1=ins.operands
    if o0.type!=X86_OP_MEM or o1.type!=X86_OP_IMM: continue
    if o0.mem.base==0: continue
    base=ins.reg_name(o0.mem.base)
    store.append((va, base, o0.mem.disp & 0xffffffff, o1.imm))
print('decoded stores with object base: %d' % len(store))
CLSVIEW=collections.defaultdict(set)
for vt,(c,m,nm) in VT.items():
    if nm: CLSVIEW[nm].add(m)

# group by (function, base register) using entry set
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

groups=collections.defaultdict(list)
for va,base,disp,imm in sorted(store):
    groups[(entry_of(va), base)].append((va,base,disp,imm))

def law(seq):
    """seq = [(va,base,disp,imm)] -> (ascending_ok, full_ok, cls, mds)"""
    cls=VT[seq[0][3]][2]
    if cls is None: return None
    mds=[VT[t[3]][1] for t in seq]
    asc = mds==sorted(mds) and len(set(mds))==len(mds)
    full = set(mds)==CLSVIEW[cls]
    return asc, full, cls, mds

stat=collections.Counter(); asc_viol=[]; full_viol=[]; lawful=[]
for (f,base),seq in groups.items():
    if len(seq)<2: continue
    stat['blocks>=2']+=1
    r=law(seq)
    if r is None: stat['no_class']+=1; continue
    asc,full,cls,mds=r
    if not asc: asc_viol.append((f,base,cls,mds,[hex(t[0]) for t in seq]))
    else: stat['asc_ok']+=1
    if not full: full_viol.append((f,base,cls,mds,sorted(CLSVIEW[cls])))
    else: stat['full_ok']+=1
    if asc and full: lawful.append((f,base,cls,mds))

print('\n=== S4 co-install block law (base-register segmented) ===')
for k in sorted(stat): print('  %-14s %d' % (k, stat[k]))
print('\nASCENDING violations: %d' % len(asc_viol))
for x in asc_viol[:8]: print('   func 0x%x base=%s cls=%s mds=%s' % (x[0],x[1],x[2],x[3]))
print('FULL-SET violations: %d' % len(full_viol))
for x in full_viol[:8]: print('   func 0x%x base=%s cls=%s run=%s class=%s' % (x[0],x[1],x[2],x[3],x[4]))
print('LAWFUL blocks: %d' % len(lawful))

print('\n=== S5 positive control: the three AircraftClass install functions ===')
for f in (0x413d20, 0x414080, 0x41b430):
    for base in ('esi','edi','ebx'):
        seq=groups.get((f,base))
        if seq and len(seq)>=2:
            r=law(seq)
            print('  func 0x%x base=%-3s n=%d -> asc=%s full=%s cls=%s mds=%s' %
                  (f,base,len(seq),r[0],r[1],r[2],r[3]))

print('\n=== S6 negative controls on a lawful block ===')
if lawful:
    f,base,cls,mds=lawful[0]
    seq=groups[(f,base)]
    rev=list(reversed(seq))
    r=law(rev)
    print('  block func 0x%x base=%s cls=%s mds=%s' % (f,base,cls,mds))
    print('  NEG1 reversed order -> asc=%s (must be False)' % r[0])
    r2=law(seq[:-1])
    print('  NEG2 drop last store -> full=%s (must be False)' % r2[1])
    r3=law(seq+[seq[0]])
    print('  NEG3 duplicate first store -> asc=%s (must be False)' % r3[0])

print('\n=== S7 cardB cross-check: 0x5518 stores in function 0x6cfe20 ===')
for va in (0x6cfe30,0x6cfe3c,0x6cfe6e,0x6d0239):
    b=read(va,10)
    ins=decode_at(va)
    print('  0x%x %-24s %s' % (va, b.hex(' '), (ins.mnemonic+' '+ins.op_str) if ins else 'DECODE_FAIL'))
