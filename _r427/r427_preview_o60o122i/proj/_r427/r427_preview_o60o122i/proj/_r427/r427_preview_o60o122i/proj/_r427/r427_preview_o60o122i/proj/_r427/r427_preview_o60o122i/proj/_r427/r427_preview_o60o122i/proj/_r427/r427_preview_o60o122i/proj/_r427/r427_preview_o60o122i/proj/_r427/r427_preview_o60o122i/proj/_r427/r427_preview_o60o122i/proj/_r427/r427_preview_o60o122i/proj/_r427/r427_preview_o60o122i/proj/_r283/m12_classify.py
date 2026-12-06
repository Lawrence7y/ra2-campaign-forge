#!/usr/bin/env python3
# R283 main m12: classify the 87 ascending violations and close the store-count reconciliation.
#  C1 reconcile 5731 (all C7 /0 imm=vtable) vs 4277 (with object base register, no index).
#  C2 classify ascending violations: DEGENERATE (same mdisp, two distinct COLs) vs REAL (order).
#  C3 test the explaining law for REAL violations:
#     "a block is ascending-ordered iff its mdisp=4 store's base register is derived by lea
#      from the block root; when the code instead stores through a freshly computed pointer
#      (lea esi,[edi+4] before the block) the 4-store appears out of position."
#  Controls: POS = funcs 0x413d20 / 0x41b430 lawful and their 4-store uses lea ebp/ebx;
#            NEG = treat the lea-derived base as an independent root -> 0x414080 must become lawful
#                  (it is the only offender whose base is lea-derived), so the rule must predict it.
import sys, struct, collections, bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB,TVS=0x401000,0x3df38d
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
CLSVIEW=collections.defaultdict(set)
CLSCOL=collections.defaultdict(set)
for vt,(c,m,nm) in VT.items():
    if nm: CLSVIEW[nm].add(m); CLSCOL[nm].add(c)

det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
CH=0x10000; pos=0; N=len(TEXT)
callset=set(); alias={}
raw_stores=[]; allC7=[]
stores=[]; rets=[]
while pos<N:
    blk=TEXT[pos:pos+CH]
    for addr,size,mnem,op in lite.disasm_lite(blk,TB+pos):
        if mnem=='call' and op.startswith('0x'):
            t=int(op,16)
            if in_text(t): callset.add(t)
    alias.clear()
    for ins in det.disasm(blk, TB+pos):
        m=ins.mnemonic; ops=ins.operands
        if m.startswith('ret'):
            rets.append(ins.address); alias.clear(); continue
        if len(ops)==2 and ops[0].type==X86_OP_MEM and ops[1].type==X86_OP_IMM and ops[1].imm in VT \
           and ins.bytes and ins.bytes[0]==0xc7:
            allC7.append((ins.address, ins.reg_name(ops[0].mem.base) if ops[0].mem.base else '-',
                          ops[0].mem.disp & 0xffffffff, ops[0].mem.index))
        if m=='lea' and len(ops)==2 and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_MEM \
           and ops[1].mem.base!=0 and ops[1].mem.index==0:
            src=ins.reg_name(ops[1].mem.base); root,k=alias.get(src,(src,0))
            alias[ins.reg_name(ops[0].reg)]=(root,(k+(ops[1].mem.disp & 0xffffffff))&0xffffffff)
            continue
        if len(ops)==2 and ops[0].type==X86_OP_MEM and ops[1].type==X86_OP_IMM and ops[1].imm in VT \
           and ops[0].mem.base!=0 and ops[0].mem.index==0:
            bn=ins.reg_name(ops[0].mem.base); root,k=alias.get(bn,(bn,0))
            folded = bn in alias
            stores.append((ins.address, root, (k+(ops[0].mem.disp & 0xffffffff))&0xffffffff,
                           ops[1].imm, VT[ops[1].imm][2], VT[ops[1].imm][1], bn, folded))
            continue
        if ops and ops[0].type==X86_OP_REG and m not in ('cmp','test','push'):
            alias.pop(ins.reg_name(ops[0].reg),None)
    pos+=CH

print('== C1 store-count reconciliation ==')
print('C7 /0 with vtable imm (any addressing)        : %d   (R282 baseline 5731)' % len(allC7))
nobase=[x for x in allC7 if x[1]=='-']
noidx=[x for x in allC7 if x[3]!=0]
print('  of which base register == none (absolute)   : %d' % len(nobase))
print('  of which memory operand uses an index reg   : %d' % len(noidx))
print('stores with object base and no index (used)   : %d' % len(stores))
print('  reconciliation: %d = %d + %d + %d' % (len(allC7), len(stores), len(nobase), len(noidx)))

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
RETS=sorted(rets)
def seg(a): return (entry_of(a), bisect.bisect_left(RETS,a))
segs=collections.defaultdict(list)
for t in sorted(stores): segs[seg(t[0])].append(t)
CO=[]; RW=0
for k,lst in segs.items():
    cur=[]
    runs=[]
    for t in lst:
        if cur and t[4]==cur[-1][4] and t[1]==cur[-1][1] and t[2]!=cur[-1][2]: cur.append(t)
        else:
            if cur: runs.append(cur)
            cur=[t]
    if cur: runs.append(cur)
    for r in runs:
        if len(r)<2: continue
        if len({t[2] for t in r})<len(r): RW+=1
        else: CO.append(r)
print('\nCOINSTALL blocks=%d  REWRITE runs=%d' % (len(CO), RW))

# ---------- C2 classification
DEGEN=[]; REAL=[]
for blk in CO:
    mds=[t[5] for t in blk]
    if mds==sorted(mds) and len(set(mds))==len(mds): continue
    if len(set(mds))<len(mds): DEGEN.append(blk)
    else: REAL.append(blk)
print('\n== C2 classification of ascending violations ==')
print('DEGENERATE (two stores, same mdisp, different COL) : %d' % len(DEGEN))
print('REAL order violations (distinct mdisp, out of order): %d' % len(REAL))
for blk in REAL:
    print('   @0x%x root=%-4s cls=%-30s mds=%s derived_bases=%s' %
          (blk[0][0],blk[0][1],blk[0][4],[t[5] for t in blk],[(t[6],t[7]) for t in blk]))
dd=collections.Counter()
for blk in DEGEN:
    dd[(blk[0][4], tuple(sorted(t[5] for t in blk)))]+=1
print('DEGENERATE breakdown (class, mdisp multiset) top10:')
for k2,c in dd.most_common(10): print('   %-46s %s  x%d' % (k2[0],k2[1],c))
print('DEGENERATE: all stores at mdisp=0 ? %s' % all(all(t[5]==0 for t in b) for b in DEGEN))
# verify the degenerate pairs really are distinct COLs
print('DEGENERATE sample check (distinct COL per store?):')
for blk in DEGEN[:5]:
    print('   @0x%x cls=%s COLs=%s' % (blk[0][0],blk[0][4],[hex(t[3]-4) for t in blk]))

# ---------- C3 explaining law for REAL violations
print('\n== C3 explaining law: REAL violators use a lea-derived base for the 4-store ==')
for blk in REAL:
    b4=[t for t in blk if t[5]==4]
    print('   @0x%x cls=%s  4-store base=%s folded=%s' %
          (blk[0][0],blk[0][4],[t[6] for t in b4],[t[7] for t in b4]))
print('\n== C3 control: among the 318 lawful blocks, how many have an unfolded base? ==')
lawful=[b for b in CO if [t[5] for t in b]==sorted(t[5] for t in b) and len({t[5] for t in b})==len(b)]
unf=[b for b in lawful if not all(t[7] for t in b)]
print('lawful=%d  of which contain at least one unfolded store=%d' % (len(lawful), len(unf)))
print('\n== C3 NEG: treat lea-derived bases as independent roots, re-segment ==')
# rebuild using base-register identity only (no folding)
stores2=[]
for t in stores:
    stores2.append((t[0], t[6], t[2] if not t[7] else (t[2]-0) & 0xffffffff, t[3], t[4], t[5], t[6], t[7]))
segs2=collections.defaultdict(list)
for t in sorted(stores2): segs2[seg(t[0])].append(t)
CO2=[]
for k,lst in segs2.items():
    cur=[]; runs=[]
    for t in lst:
        if cur and t[4]==cur[-1][4] and t[1]==cur[-1][1] and t[2]!=cur[-1][2]: cur.append(t)
        else:
            if cur: runs.append(cur)
            cur=[t]
    if cur: runs.append(cur)
    for r in runs:
        if len(r)>=2 and len({t[2] for t in r})==len(r): CO2.append(r)
bad2=[b for b in CO2 if [t[5] for t in b]!=sorted(t[5] for t in b) or len({t[5] for t in b})!=len(b)]
print('without folding: COINSTALL blocks=%d  ascending violations=%d  (with folding: %d / %d)' %
      (len(CO2), len(bad2), len(CO), len(DEGEN)+len(REAL)))
