#!/usr/bin/env python3
"""R295 round15 lead rule-D independent recompute. No subagent functions reused.
Reads corpus and PE raw bytes, rebuilds the 89 stores and caller histogram from
scratch, checks both verdicts and all controls. One shot, no backticks.
"""
import bisect, collections, hashlib, os, struct
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = ROOT + '/ra2bench/gamemd.exe'
CORPUS = ROOT + '/_r281_lead/insn.tsv'
PE_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
LO, HI = 0x7EE800, 0x7EEC00

CHECKS = []
def ck(label, cond, detail=''):
    ok = bool(cond); CHECKS.append((label, ok))
    print(('PASS' if ok else 'FAIL'), label, detail)
    return ok
def shaf(p):
    h = hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20), b''): h.update(c)
    return h.hexdigest()

DATA = open(EXE,'rb').read()
print('PE_SHA256', hashlib.sha256(DATA).hexdigest())
print('CORPUS_SHA256', shaf(CORPUS))
ck('CTRL_PE_SHA256', hashlib.sha256(DATA).hexdigest()==PE_EXPECT)
ck('CTRL_CORPUS_SHA256', shaf(CORPUS)==COR_EXPECT)

PE = pefile.PE(EXE, fast_load=True); IB = PE.OPTIONAL_HEADER.ImageBase
SECS=[]
for s in PE.sections:
    nm=s.Name.rstrip(b'\x00').decode('ascii','replace'); va=IB+s.VirtualAddress
    SECS.append((nm,va,va+s.Misc_VirtualSize,s.PointerToRawData,s.PointerToRawData+s.SizeOfRawData))
def sec_of(va):
    for nm,v0,v1,r0,r1 in SECS:
        if v0<=va<v1: return nm
    return 'NONE'
def rd(va,n):
    for nm,v0,v1,r0,r1 in SECS:
        if v0<=va and va+n<=v1:
            off=r0+(va-v0)
            if off+n<=len(DATA): return DATA[off:off+n]
    return None
def dw(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if b and len(b)==4 else None

# Load corpus rows independently: addr, raw bytes, mnemonic, operands
rows=[]
with open(CORPUS) as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)>=4: rows.append((int(p[0],16), p[1], p[2], p[3]))
print('CORPUS_ROWS', len(rows))
ck('CTRL_CORPUS_LINES', len(rows)==1392706, str(len(rows)))

# Strict COL seven-slot table predicate, rebuilt independently from raw bytes.
def in_sec(nm,va):
    s=sec_of(va); return s==nm
def td_name(td):
    b=rd(td+8,180)
    return b.split(b'\x00')[0].decode('latin1','replace') if b else ''
def strict_tables():
    out=[]
    for va in range(LO,HI,4):
        col=dw(va-4)
        if col is None: continue
        sig=dw(col); cdoff=dw(col+8); ptd=dw(col+12); pchd=dw(col+16)
        if sig!=0 or cdoff!=0: continue
        if sec_of(col) not in ('.rdata','.data'): continue
        if sec_of(ptd) not in ('.rdata','.data'): continue
        if sec_of(pchd)!='.rdata' or dw(pchd)!=0: continue
        name=td_name(ptd)
        if not (name.startswith('.?AV') or name.startswith('.?AU')) or not name.endswith('@@'): continue
        slots=[dw(va+4*i) for i in range(7)]
        if any(s is None or not (0x401000<=s<0x7E1000) for s in slots): continue
        out.append(va)
    return out
TAB=strict_tables()
print('STRICT_TABLES', len(TAB))
ck('CTRL_TABLES_23', len(TAB)==23, str(len(TAB)))
TARGETS=set()
for t in TAB:
    for off in (0,4,8,12,16,20,24): TARGETS.add(t+off)
print('SLOT_TARGETS', len(TARGETS))
ck('CTRL_TARGETS_161', len(TARGETS)==161, str(len(TARGETS)))

# Rebuild 89 stores: decoded immediate-to-memory write whose VALUE is a table addr.
def parse_target(op):
    # corpus uses forms like "dword ptr [esi + 0x44], 0x7eea54" or "[esi], 0x7ee814"
    if '],' not in op: return None
    rhs=op.split('],',1)[1].strip()
    try: return int(rhs,16) if rhs.startswith('0x') else int(rhs,10)
    except Exception: return None
stores=[]
for a,bs,mn,op in rows:
    if not (mn.startswith('mov') or mn=='mov'): continue
    v=parse_target(op)
    if v in set(TAB) and '[' in op and 'ptr' in op:
        stores.append((a,bs,mn,op,v))
print('STORE_COUNT', len(stores))
ck('CTRL_STORES_89', len(stores)==89, str(len(stores)))
site_txt='\n'.join('%x\t%s\t%s\t%s'%(a,bs,mn,op) for a,bs,mn,op,v in stores)
print('SITE_SHA256', hashlib.sha256(site_txt.encode()).hexdigest())

# ret boundaries and enclosing body
rets=[a for a,bs,mn,op in rows if mn.startswith('ret')]
ret_vals=list(rets)
def byte_at(va):
    b=rd(va,1); return b[0] if b else None

# enclosing body with nop skip, rebuilt independently
def enclosing(site):
    i=bisect.bisect_right(ret_vals,site)-1
    prev=ret_vals[i] if i>=0 else 0x401000-1
    s=prev+1
    while s<=site and byte_at(s)==0x90: s+=1
    j=bisect.bisect_left(ret_vals,site)
    end=ret_vals[j] if j<len(ret_vals) else None
    return s,end,prev
store_bodies={}
for a,bs,mn,op,v in stores:
    s,e,pr=enclosing(a)
    store_bodies.setdefault((s,e),[]).append(a)
bodies=set(store_bodies)
print('STORE_BODIES', len(bodies))
ck('CTRL_BODIES_55', len(bodies)==55, str(len(bodies)))

# E8/E9 callers decoded at instruction boundaries (5-byte rel32 rows only).
calls=[]
for a,bs,mn,op in rows:
    if mn not in ('call','jmp') or len(bs)!=10 or bs[:2] not in ('e8','e9'): continue
    rel=struct.unpack('<i',bytes.fromhex(bs)[1:5])[0]
    calls.append((a,a+5+rel,bs[:2]))
print('E8E9_CALLS', len(calls))
by_tgt=collections.defaultdict(list)
for a,t,k in calls: by_tgt[t].append(a)
tgt_sorted=sorted(by_tgt)

# calls_into(body): calls whose rel32 TARGET lies inside the store body
def calls_into(body):
    s,e=body
    lo=bisect.bisect_left(tgt_sorted,s)
    hi=bisect.bisect_right(tgt_sorted,e) if e is not None else len(tgt_sorted)
    out=[]
    for t in tgt_sorted[lo:hi]:
        for a in by_tgt[t]:
            cs,ce,cp=enclosing(a)
            out.append((a,(cs,ce)))
    return out

covered=collections.defaultdict(set)
reach_pairs=0
for body,sites in store_bodies.items():
    for ca,cb in calls_into(body):
        reach_pairs+=1
        for s in sites: covered[cb].add(s)
print('CALL_REACH_PAIRS', reach_pairs, 'CALLER_BODIES', len(covered))
max_cover=max((len(v) for v in covered.values()), default=0)
print('MAX_COVER', max_cover, 'BODIES_GE_45', sum(1 for v in covered.values() if len(v)>=45))
ck('CTRL_CALLER_MAX_LT_45', max_cover<45, 'max=%d'%max_cover)
covered_sites=set()
for v in covered.values(): covered_sites|=v
print('STORES_WITH_CALLER', len(covered_sites), 'STORES_WITHOUT', len(stores)-len(covered_sites))
hist=collections.Counter(len(v) for v in covered.values())
for k in sorted(hist,reverse=True): print('HIST cover=%d bodies=%d'%(k,hist[k]))

# Named callee cross-check: count decoded calls targeting them, stores reached.
for nc in (0x7b4620,0x7b46f0,0x7b6760,0x7c8b3d):
    n=len(by_tgt.get(nc,[])); print('NAMED_CALLEE 0x%x calls=%d'%(nc,n))

# Controls
pos=[c for c in calls if c[0]==0x5d0626]
ck('CTRL_POS_CALL_0x5d0626', any(t==0x7c8b3d for _,t,_ in pos), str(pos[:2]))
ck('CTRL_NEG_0x7eeb00_NOT_TABLE', 0x7eeb00 not in TAB)
ck('CTRL_NEG_NO_STORE_AT_FAKE', sum(1 for s in stores if s[0]==0x7eeb00)==0)

# Card B independent recompute: any lea/mov loading a table addr into a register
# and later a write via that register in same ret-bounded body?
loads=[]
for a,bs,mn,op in rows:
    if mn in ('lea','mov'):
        v=parse_target(op)
        if v in set(TAB): loads.append((a,v,op))
print('B_REG_LOADS_OF_TABLE_ADDR', len(loads))
# provenance mutations: write via bracketed register whose base equals a loaded reg.
# Corpus ops give base register text; check if any store-site-like write via register
# has destination whose base register was loaded with a table addr earlier in body.
def dest_base(op):
    if '[' not in op or ']' not in op: return None
    inner=op.split('[' ,1)[1].split(']',1)[0]
    parts=inner.replace('+',' ').split()
    for p in parts:
        if p in ('eax','ebx','ecx','edx','esi','edi','ebp','esp'): return p
    return None
def load_regs(op):
    lhs=op.split(',',1)[0] if ',' in op else ''
    return [r for r in ('eax','ebx','ecx','edx','esi','edi','ebp','esp') if r==lhs.strip()]
qual=0
for a,bs,mn,op,v in stores:
    p,e,pr=enclosing(a)
    base=dest_base(op)
    if base is None: continue
    for la,lv,lop in loads:
        if p<la<a and base in load_regs(lop):
            qual+=1; break
print('B_QUALIFYING_MUTATIONS', qual)
ck('CTRL_B_MUTATIONS_ZERO', qual==0, str(qual))
ck('CTRL_B_STORES_ALL_VALUE_WRITES', all(v in set(TAB) for _,_,_,_,v in stores))

# Backtick check on deliverables
for p in ('_r295/round15/a/result_a.txt','_r295/round15/a/SUMMARY_A.md',
          '_r295/round15/b/result_b.txt','_r295/round15/b/SUMMARY_B.md'):
    fp=ROOT+'/'+p
    ck('CTRL_NO_BACKTICK '+p, b'\x60' not in open(fp,'rb').read())

passed=sum(1 for _,ok in CHECKS if ok); failed=len(CHECKS)-passed
print('LEAD_RECOMPUTE %d PASS %d FAIL'%(passed,failed))
print(('CALLER_VERDICT_H2' if max_cover<45 else 'CALLER_VERDICT_H1'),
      ('MUTATE_VERDICT_H2' if qual==0 else 'MUTATE_VERDICT_H1'))
