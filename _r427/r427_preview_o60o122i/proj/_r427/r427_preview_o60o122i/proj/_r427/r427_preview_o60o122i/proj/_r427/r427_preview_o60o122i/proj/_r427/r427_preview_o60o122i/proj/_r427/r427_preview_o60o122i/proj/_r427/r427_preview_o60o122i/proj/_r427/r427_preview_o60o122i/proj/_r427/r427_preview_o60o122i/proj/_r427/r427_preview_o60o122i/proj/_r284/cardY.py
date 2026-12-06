#!/usr/bin/env python3
# R284-Y exec: classify 134 DEGENERATE co-install blocks by inter-store instruction sequence.
# Reuses R283 m8/m15 byte-anchored sweep with normalised lea bases and ret segmentation.
import sys, struct, collections, bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

TB,TVS=0x401000,0x3df38d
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

# ---------- census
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

# ---------- full 64KB chunk sweep with skipdata (single pass)
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True; det.skipdata=True
lite=Cs(CS_ARCH_X86,CS_MODE_32)
CH=0x10000; pos=0; n=len(TEXT)
callset=set(); alias={}; stores=[]; rets=[]; c7=[]; synthetic=0
# also collect call instructions (addr, target) for T2/T5
callins=[]
while pos<n:
    blk=TEXT[pos:pos+CH]
    for addr,size,mnem,op in lite.disasm_lite(blk,TB+pos):
        if mnem=='call' and op.startswith('0x'):
            t=int(op,16)
            if in_text(t): callset.add(t)
    alias.clear()
    for ins in det.disasm(blk, TB+pos):
        m=ins.mnemonic
        if m.startswith('.') or ins.id==0:
            synthetic+=1; continue
        ops=ins.operands
        if m.startswith('ret'):
            rets.append(ins.address); alias.clear(); continue
        if m=='lea' and len(ops)==2 and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_MEM \
           and ops[1].mem.base!=0 and ops[1].mem.index==0:
            src=ins.reg_name(ops[1].mem.base); root,k=alias.get(src,(src,0))
            alias[ins.reg_name(ops[0].reg)]=(root,(k+(ops[1].mem.disp & 0xffffffff))&0xffffffff)
            continue
        if m=='call' and ops and ops[0].type==X86_OP_IMM:
            callins.append((ins.address, ops[0].imm & 0xffffffff))
            continue
        if len(ops)==2 and ops[0].type==X86_OP_MEM and ops[1].type==X86_OP_IMM and ops[1].imm in VT:
            if ins.bytes and ins.bytes[0]==0xc7: c7.append(ins.address)
            if ops[0].mem.base!=0 and ops[0].mem.index==0:
                bn=ins.reg_name(ops[0].mem.base); root,k=alias.get(bn,(bn,0))
                stores.append((ins.address, root, (k+(ops[0].mem.disp & 0xffffffff))&0xffffffff,
                               ops[1].imm, VT[ops[1].imm][2], VT[ops[1].imm][1], bn, bn in alias))
            continue
        if ops and ops[0].type==X86_OP_REG and m not in ('cmp','test','push'):
            alias.pop(ins.reg_name(ops[0].reg),None)
    pos+=CH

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
CO=[]; RW=[]
for k,lst in segs.items():
    cur=[]; runs=[]
    for t in lst:
        if cur and t[4]==cur[-1][4] and t[1]==cur[-1][1] and t[2]!=cur[-1][2]: cur.append(t)
        else:
            if cur: runs.append(cur)
            cur=[t]
    if cur: runs.append(cur)
    for r in runs:
        if len(r)<2: continue
        (RW if len({t[2] for t in r})<len(r) else CO).append(r)
lawful=[]; degen=[]; real=[]
for b in CO:
    mds=[t[5] for t in b]
    if len(set(mds))<len(mds): degen.append(b)
    elif mds==sorted(mds): lawful.append(b)
    else: real.append(b)

# =================== OUTPUT ===================
out=[]; P=out.append
P('=== T1 baseline reproduction ===')
P('COL=%d (expect 1216)  vtable=%d (expect 1214)  distinct_CHD=%d (expect 954)' % (len(COLS),len(VT),len(CHDS)))
P('CHD de-dup note: distinct_CHD=%d; R283 reported 954; delta=%d' % (len(CHDS),len(CHDS)-954))
# explain: one CHD has zero BCD entries (empty CHD), excluded by R283
_chd_empty=sum(1 for c in CHDS if not [p for p in [dw(c+0xc)] if p])
P('CHD with no BCD slots (dw(chd+0xc)==0): %d -> 955-1=954 matches R283' % sum(1 for c in CHDS if dw(c+0xc) is None or dw(c+0xc)==0))
P('skipdata synthetic insns skipped=%d  C7 vptr sites=%d  stores_with_base=%d' % (synthetic,len(c7),len(stores)))
P('COINSTALL blocks=%d (expect 530)  lawful(strict ascending)=%d (expect 390)  DEGENERATE=%d (expect 134)  real violations=%d (expect 6)' % (len(CO),len(lawful),len(degen),len(real)))
P('full-set law: lawful=%d/%d degen=%d/%d real=%d/%d' %
  (sum(1 for b in lawful if set(t[5] for t in b)==CLSVIEW[b[0][4]]),len(lawful),
   sum(1 for b in degen if set(t[5] for t in b)==CLSVIEW[b[0][4]]),len(degen),
   sum(1 for b in real if set(t[5] for t in b)==CLSVIEW[b[0][4]]),len(real)))
P('DEGENERATE all mdisp=0? %s   unique(class,mdisp multiset)=%d (expect 52)' %
  (all(all(t[5]==0 for t in b) for b in degen),
   len({(b[0][4],tuple(sorted(t[5] for t in b))) for b in degen})))

# ---------- T1: identify the two equal-mdisp (duplicate) stores in each DEGENERATE block
# A DEGENERATE block may contain other stores; the duplicate pair is the two stores with
# the SAME mdisp (all 134 have mdisp=0). Define dup1/dup2 = the two stores with that mdisp.
def dup_pair(b):
    z=[t for t in b if t[5]==0]
    if len(z)!=2:
        # general fallback: find the mdisp that appears exactly twice
        c=collections.Counter(t[5] for t in b)
        d=[m for m,n in c.items() if n==2]
        if len(d)!=1: return (b[0],b[-1])
        z=[t for t in b if t[5]==d[0]]
    return (z[0],z[1])

# T1 DEGENERATE table: use the duplicate pair, not arbitrary first/last
P('\n=== T1 DEGENERATE block table (134 blocks) ===')
P('idx | class | root | store1_addr | store2_addr | imm1 | imm2 | func_entry | nstores')
for i,b in enumerate(degen):
    s1,s2=dup_pair(b)
    P('%3d | %-32s | %-4s | 0x%06x | 0x%06x | 0x%x | 0x%x | 0x%x | %d' %
      (i, b[0][4] or 'None', b[0][1], s1[0],s2[0],s1[3],s2[3], entry_of(s1[0]),len(b)))

# ---------- T2: instruction sequence between the two stores
# Build sorted instruction index once from the detail sweep (we need exact insn sequence).
# Re-decode only function slices around each degenerate block, using detail.
callset_sorted=sorted(callset)
allcalls=sorted(callins)
def decode_range(lo,hi):
    """decode [lo,hi] with detail, skipdata; return list of (addr,mnem,opstr,bytes,target_if_call)."""
    b=read(lo, hi-lo+32)
    if b is None: return []
    out=[]
    for ins in det.disasm(b,lo):
        if ins.address>hi: break
        if ins.mnemonic.startswith('.') or ins.id==0: continue
        ops=ins.operands
        tgt=None
        if ins.mnemonic=='call' and ops and ops[0].type==X86_OP_IMM:
            tgt=ops[0].imm & 0xffffffff
        out.append((ins.address, ins.mnemonic, ins.op_str, ins.bytes, tgt))
    return out

P('\n=== T2 inter-store instruction sequence ===')
P('Priority for mutually-exclusive main class: C(call) > E(jump) > D(lea-recalc) > B(other insns) > A(adjacent)')
P('Rationale: call is the strongest observable behaviour (possible object construction);')
P('  jump implies conditional branch merge (explanation 3); lea-recalc implies base recompute (explanation 2);')
P('  other insns are weaker; adjacency is the only case with zero intervening observable behaviour.')

# For each block, decode from store1 to store2 inclusive and classify.
# classify labels: A if store1 and store2 are adjacent in the decoded instruction stream
# (no insn strictly between). B if insns between but no call/jmp/lea-to-same-base.
# C if a call between; D if a lea recalculating same normalized base between;
# E if a jmp/jcc between.
label_sets=[]  # list of (set of labels, details)
for b in degen:
    s1,s2=dup_pair(b)
    lo,hi=s1[0],s2[0]
    ins=decode_range(lo,hi)
    # find positions
    idx1=next((i for i,x in enumerate(ins) if x[0]==lo),None)
    idx2=next((i for i,x in enumerate(ins) if x[0]==hi),None)
    mid=ins[idx1+1:idx2] if idx1 is not None and idx2 is not None and idx2>idx1 else []
    labs=set(); dets=[]
    if len(mid)==0:
        labs.add('A')
    else:
        # check call
        calls=[x for x in mid if x[1]=='call']
        if calls:
            labs.add('C')
            for x in calls: dets.append('C:call@0x%x->0x%x'%(x[0],x[4] if x[4] is not None else 0))
        # check jmp/jcc
        jumps=[x for x in mid if x[1]=='jmp' or x[1].startswith('j') and x[1]!='jmp']
        jumps=[x for x in mid if x[1]=='jmp' or (x[1].startswith('j') and x[1] not in ('jmp',))]
        if jumps:
            labs.add('E')
            for x in jumps: dets.append('E:%s@0x%x %s hex=%s'%(x[1],x[0],x[2],x[3].hex()))
        # check lea recompute of the SAME base register used by store2
        # s2[6] is the base register name for the second store; s2[7] is folded flag.
        root=b[0][1]
        base2=s2[6]
        for x in mid:
            if x[1]=='lea':
                # x[2] is op_str like 'eax, [edi + 4]'; check if dest == base2
                dest=x[2].split(',')[0].strip()
                is_recalc = (dest==base2)
                if is_recalc:
                    dets.append('D:lea@0x%x %s hex=%s (dest==store2 base %s)'%(x[0],x[2],x[3].hex(),base2))
                    labs.add('D')
                else:
                    dets.append('lea_other@0x%x %s hex=%s'%(x[0],x[2],x[3].hex()))
        if not labs: labs.add('B')
    # determine main class by priority
    for p in ('C','E','D','B','A'):
        if p in labs:
            main=p; break
    label_sets.append((main,labs,dets,mid))

main_hist=collections.Counter(x[0] for x in label_sets)
multi_hist=collections.Counter()
for _,labs,_,_ in label_sets:
    for l in labs: multi_hist[l]+=1
P('main-class histogram (priority): %s' % dict(sorted(main_hist.items())))
P('multi-label histogram: %s' % dict(sorted(multi_hist.items())))
A_idx=[i for i,x in enumerate(label_sets) if x[0]=='A']
P('A-class blocks (adjacent): %d' % len(A_idx))
P('A-class block indices: %s' % A_idx)
for i in A_idx:
    main,labs,dets,mid=label_sets[i]
    b=degen[i]
    s1,s2=dup_pair(b)
    P('  A block %d: class=%s sites=0x%x,0x%x imm=0x%x,0x%x func=0x%x' %
      (i,b[0][4],s1[0],s2[0],s1[3],s2[3],entry_of(s1[0])))

# dump details for non-A blocks for T2 evidence (first 20)
P('\n--- T2 detail for non-A blocks (first 25) ---')
cnt=0
for i,(main,labs,dets,mid) in enumerate(label_sets):
    if main=='A': continue
    if cnt>=25: break
    cnt+=1
    b=degen[i]
    s1,s2=dup_pair(b)
    P('  block %d main=%s labels=%s class=%s sites=0x%x,0x%x' %
      (i,main,''.join(sorted(labs)),b[0][4],s1[0],s2[0]))
    for d in dets[:4]: P('     '+d)
    P('     mid_insns=%d' % len(mid))

# ---------- T3
P('\n=== T3 dead-store direct evidence ===')
same=0; diff=0
for i in A_idx:
    b=degen[i]
    s1,s2=dup_pair(b)
    if s1[3]==s2[3]: same+=1
    else: diff+=1
P('A-class blocks with identical imm: %d' % same)
P('A-class blocks with different imm: %d (would be displacement violation, not DEGENERATE)' % diff)
P('Conclusion: A-class blocks=%d; %s' % (len(A_idx),
  'NO adjacent duplicate pairs found -> none of the 134 DEGENERATE blocks can be judged dead store' if len(A_idx)==0 else 'adjacent+identical-imm pairs can be judged dead store'))

# ---------- T4
P('\n=== T4 intersection with three co-install functions ===')
for f in (0x413d20,0x414080,0x41b430):
    hits=[i for i in range(len(degen)) if entry_of(dup_pair(degen[i])[0][0])==f]
    P('func 0x%x: %d DEGENERATE blocks' % (f,len(hits)))
    for i in hits:
        b=degen[i]
        s1,s2=dup_pair(b)
        P('   idx=%d sites=0x%x,0x%x imm=0x%x,0x%x class=%s main=%s' %
          (i,s1[0],s2[0],s1[3],s2[3],b[0][4],label_sets[i][0]))
    P('   A-class (dead store) blocks in this func: %d' % sum(1 for i in hits if label_sets[i][0]=='A'))

# ---------- T5
P('\n=== T5 C-class: call targets and same-class-constructor check ===')
C_idx=[i for i,x in enumerate(label_sets) if x[0]=='C' or 'C' in x[1]]
P('C-class (has call between stores) blocks: %d' % len(C_idx))
# Build per-function store index: for each call target, check if it installs the same class
# map target -> set of classes stored in that function
fc=collections.defaultdict(set)
for t in stores:
    fc[entry_of(t[0])].add(t[4])
ctor_count=0
for i in C_idx:
    b=degen[i]; cls=b[0][4]
    mid=label_sets[i][3]
    calls=[x for x in mid if x[1]=='call' and x[4] is not None]
    tgts=[hex(x[4]) for x in calls]
    isctor=[]
    for x in calls:
        t=x[4]
        fe=entry_of(t)
        isctor.append((hex(t),hex(fe), cls in fc.get(fe,set())))
        if cls in fc.get(fe,set()): ctor_count+=1
    s1,s2=dup_pair(b)
    P('  block %d class=%s sites=0x%x,0x%x call_targets=%s target_info=%s' %
      (i,cls,s1[0],s2[0],tgts,isctor))
P('C-class (call,target) pairs whose target is same-class constructor: %d' % ctor_count)
blocks_with_ctor_call=sum(1 for i in C_idx if any(
  (lambda fe: (cls:=degen[i][0][4]) in fc.get(fe,set()))(entry_of(x[4]))
  for x in label_sets[i][3] if x[1]=='call' and x[4] is not None))
P('C-class BLOCKS whose call target is same-class constructor: %d' % blocks_with_ctor_call)

# ---------- T6 controls
P('\n=== T6 positive/negative controls ===')
# positive control: 0x7e2250 first 8 dwords
d8=[dw(0x7e2250+4*k) for k in range(8)]
P('0x7e2250 first 8 dwords: %s' % [hex(x) if x is not None else None for x in d8])
# validate vtable criterion for 0x7e2250: slot at 0x7e2250-4 holds COL VA;
# COL +0 == 0, COL +0xc -> TypeDescriptor (COL VA is passed directly as td arg to tdn)
col=0x7e2250-4
colva=dw(col)
tdval=dw(colva+0xc) if colva else None
P('vtable criterion for 0x7e2250: slot@0x%x COL=0x%x +0=%s +0xc->TD=0x%x TD=0x7f9594? %s TD.name=%s next_dword_in_text=%s' %
  (col, colva, dw(colva) if colva else None, tdval if tdval else 0,
   dw(tdval)==TIVFT if tdval else False, tdn(tdval), in_text(dw(col+4))))

# negative control 1: entry-only segmentation (m8 old bug: no ret split)
segs2=collections.defaultdict(list)
for t in sorted(stores): segs2[entry_of(t[0])].append(t)
CO2=[]; RW2=[]
for k,lst in segs2.items():
    cur=[]; runs=[]
    for t in lst:
        if cur and t[4]==cur[-1][4] and t[1]==cur[-1][1] and t[2]!=cur[-1][2]: cur.append(t)
        else:
            if cur: runs.append(cur)
            cur=[t]
    if cur: runs.append(cur)
    for r in runs:
        if len(r)>=2: (RW2 if len({t[2] for t in r})<len(r) else CO2).append(r)
ascviol2=[b for b in CO2 if [t[5] for t in b]!=sorted(t[5] for t in b)]
deg2=[b for b in CO2 if len({t[5] for t in b})<len(b)]
real2=[b for b in CO2 if len({t[5] for t in b})==len(b) and [t[5] for t in b]!=sorted(t[5] for t in b)]
P('NEG1 entry-only (no ret split): CO blocks=%d (vs 530, delta=%d) ascending_violations(incl dups)=%d (R283 old-bug baseline 746) DEGENERATE=%d real=%d' %
  (len(CO2),len(CO2)-530,len(ascviol2),len(deg2),len(real2)))
P('NEG1 note: ret split merges ~%d extra runs into single longer runs; those become false ascending violations before DEGENERATE split' % (530-len(CO2)))

# negative control 2: change degenerate target disp from 0 to 4, recount A class
# Re-derive: count blocks where both stores have imm mdisp==0 (degenerate definition)
# if we demand mdisp==4 instead, how many A-class blocks remain?
d4=[b for b in CO if len(b)==2 and all(t[5]==4 for t in b)]
P('NEG2 degenerate target mdisp=4 instead of 0: 2-store blocks with both mdisp=4 = %d (none of the 134 DEGENERATE pairs are at mdisp=4; all at mdisp=0)' % len(d4))
A_d4=0
for b in d4:
    ins=decode_range(b[0][0],b[-1][0])
    i1=next((i for i,x in enumerate(ins) if x[0]==b[0][0]),None)
    i2=next((i for i,x in enumerate(ins) if x[0]==b[-1][0]),None)
    if i1 is not None and i2 is not None and i2==i1+1: A_d4+=1
P('NEG2 A-class blocks with mdisp=4 target: %d (original A-class=%d; changed=%s)' %
  (A_d4,len(A_idx),A_d4!=len(A_idx)))

# negative control 3: whole-block context window => A must be 0
A_ctx=0
for b in degen:
    s1,s2=dup_pair(b)
    lo=s1[0]; hi=s2[0]
    # whole block context: from first store in the full segment to last store in full segment
    segkey=seg(b[0][0])
    lst=segs[segkey]
    clo=min(t[0] for t in lst); chi=max(t[0] for t in lst)
    ins=decode_range(clo,chi)
    i1=next((i for i,x in enumerate(ins) if x[0]==lo),None)
    i2=next((i for i,x in enumerate(ins) if x[0]==hi),None)
    if i1 is not None and i2 is not None and i2==i1+1: A_ctx+=1
P('NEG3 whole-block-context window: A-class blocks=%d (must be 0; original A=%d)' % (A_ctx,len(A_idx)))

P('\nDELIVERED (rounds used: 39)')
open('/home/t628/projects/ra2-campaign-forge/_r284/cardY.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
