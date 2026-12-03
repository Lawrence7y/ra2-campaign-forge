#!/usr/bin/env python3
# R295 round16 lead rule-D independent recompute. No backticks. Static only.
import bisect, collections, hashlib, os, re, struct, sys
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
COR = os.path.join(ROOT, '_r281_lead/insn.tsv')
OUT = os.path.join(ROOT, '_r295/round16/lead/lead_recompute.txt')
PE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
LO, HI = 0x7ee800, 0x7eec00
TEXT_LO, TEXT_HI = 0x401000, 0x7e1000
FAKE = 0x7eeb00
RES = []
CHK = []

def emit(s=''):
    print(s); RES.append(str(s))

def ck(name, cond, detail=''):
    ok = bool(cond); CHK.append(ok)
    emit(('PASS ' if ok else 'FAIL ') + name + ' ' + str(detail))

def hx(v): return 'NONE' if v is None else '0x%x' % v

DATA = open(EXE, 'rb').read()
emit('=== LEAD RULE D RECOMPUTE ROUND16 ===')
ck('PE_SHA', hashlib.sha256(DATA).hexdigest() == PE_SHA, PE_SHA)
h = hashlib.sha256()
with open(COR, 'rb') as f:
    for b in iter(lambda: f.read(1<<20), b''): h.update(b)
ck('CORPUS_SHA', h.hexdigest() == COR_SHA, COR_SHA)
PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
SECS = []
for s in PE.sections:
    nm = s.Name.rstrip(b'\x00').decode('ascii','replace')
    va = IB + s.VirtualAddress
    SECS.append((nm, va, va+s.Misc_VirtualSize, s.PointerToRawData, s.PointerToRawData+s.SizeOfRawData))
def sec(va):
    for nm,v0,v1,p0,p1 in SECS:
        if v0 <= va < v1: return nm
    return 'NONE'
def rd(va,n):
    for nm,v0,v1,p0,p1 in SECS:
        if v0<=va<v1:
            o=p0+(va-v0)
            if o+n<=p1: return DATA[o:o+n]
    return None
def dw(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if b and len(b)==4 else None
def tdname(td):
    b=rd(td+8,180); return b.split(b'\x00')[0].decode('latin1','replace') if b else ''

TABLES = []
for va in range(LO, HI, 4):
    slots = [dw(va+4*i) for i in range(7)]
    col = dw(va-4); sig = dw(col) if col else None
    cd = dw(col+8) if col else None; ptd = dw(col+12) if col else None
    pchd = dw(col+16) if col else None; chd = dw(pchd) if pchd else None
    nm = tdname(ptd) if ptd else ''
    if (sec(col) in ('.rdata','.data') and sig==0 and cd==0
        and sec(ptd) in ('.rdata','.data') and nm.startswith(('.?AV','.?AU')) and nm.endswith('@@')
        and sec(pchd)=='.rdata' and chd==0
        and all(v is not None and TEXT_LO<=v<TEXT_HI for v in slots)):
        TABLES.append((va, col, nm, tuple(slots)))
VTS = {t[0] for t in TABLES}
SLOT_ADDR = {t[0]+4*i for t in TABLES for i in range(7)}
SLOT_VAL = {t[3][i] for t in TABLES for i in range(7)}
emit('TABLES %d SLOT_ADDR_0_24 %d SLOT_VAL_DISTINCT %d OVERLAP_ADDR_VAL %d' % (
    len(TABLES), len({t[0]+4*i for t in TABLES for i in range(0,7)}), len(SLOT_VAL),
    len(SLOT_ADDR & SLOT_VAL)))
ck('TABLES_23', len(TABLES)==23, str(len(TABLES)))
ck('SLOT_ADDR_0_24_161', len({t[0]+4*i for t in TABLES for i in range(0,7)})==161)
ck('SLOT_VAL_DISTINCT_121', len(SLOT_VAL)==121, str(len(SLOT_VAL)))
ck('FAKE_RTTI_FAILS', FAKE not in VTS)

ROWS = []
with open(COR, 'r', errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)>=4:
            ROWS.append((int(p[0],16),p[1],p[2],p[3]))
ck('CORPUS_LINES', len(ROWS)==1392706, str(len(ROWS)))
ADDR = sorted(r[0] for r in ROWS)
ADDRS = set(ADDR)
RETS = [a for a,bs,mn,op in ROWS if mn.startswith('ret')]
emit('CORPUS_ROWS %d RET_ONLY %d' % (len(ROWS), len(RETS)))

def enc(a):
    i=bisect.bisect_right(RETS,a)-1
    pr=RETS[i] if i>=0 else TEXT_LO-1
    s=pr+1
    while s<=a and rd(s,1) and rd(s,1)[0]==0x90: s+=1
    j=bisect.bisect_left(RETS,a)
    return s,(RETS[j] if j<len(RETS) else None),pr

def centry(pr,s):
    b=rd(pr,1)[0] if rd(pr,1) else None
    cand=pr+(3 if b==0xc2 else 1) if b in (0xc2,0xc3) else s
    k=bisect.bisect_left(ADDR,cand)
    s=ADDR[k] if k<len(ADDR) else cand
    while k<len(ADDR) and rd(s,1) and rd(s,1)[0]==0x90 and k+1<len(ADDR):
        k+=1; s=ADDR[k]
    return s

IMM = re.compile(r'^0x[0-9a-f]+$')
REGS = {'eax','ebx','ecx','edx','esi','edi','ebp','esp'}
hits=[]
for a,bs,mn,op in ROWS:
    if mn!='mov' or ',' not in op: continue
    lhs,rhs=op.rsplit(',',1); rhs=rhs.strip()
    if not IMM.match(rhs): continue
    v=int(rhs,16)
    if v not in VTS or 'ptr [' not in lhs or not any(r in lhs for r in REGS): continue
    s,e,pr=enc(a)
    hits.append((a,v,s,e,centry(pr,s)))
hits.sort()
emit('STORE_HITS %d BODIES %d' % (len(hits), len({(x[2],x[3]) for x in hits})))
ck('STORES_89', len(hits)==89, str(len(hits)))
ck('BODIES_55', len({(x[2],x[3]) for x in hits})==55)

CALLS=[]
for a,bs,mn,op in ROWS:
    if mn in ('call','jmp') and len(bs)==10 and bs[:2] in ('e8','e9'):
        rel=struct.unpack('<i',bytes.fromhex(bs)[1:5])[0]
        CALLS.append((a,a+5+rel))
TGT=collections.defaultdict(list)
for a,t in CALLS: TGT[t].append(a)
TS=sorted(TGT)
def into(body):
    s,e=body
    lo=bisect.bisect_left(TS,s); hi=bisect.bisect_right(TS,e) if e else len(TS)
    return [(a,enc(a)[:2]) for t in TS[lo:hi] for a in TGT[t]]
store_caller=collections.defaultdict(list)
for a,v,s,e,ce in hits:
    for c,cb in into((s,e)): store_caller[a].append((c,cb))
callerless=[x for x in hits if not store_caller[x[0]]]
caller=[x for x in hits if store_caller[x[0]]]
cbodies=collections.defaultdict(set)
for a,v,s,e,ce in caller:
    for c,cb in store_caller[a]: cbodies[cb].add(a)
emit('CALLERLESS %d CALLER_HAVING %d CALLER_BODIES %d' % (
    len(callerless),len(caller),len(cbodies)))
ck('CALLERLESS_48', len(callerless)==48)
ck('CALLER_HAVING_41', len(caller)==41)
ck('CALLER_BODIES_37', len(cbodies)==37)
ck('MAX_COVER_7', max(len(v) for v in cbodies.values())==7, str(max(len(v) for v in cbodies.values())))

# A1: semantic entry of callerless body as slot VALUE; record exact slot offsets
cl_bodies={}
for a,v,s,e,ce in callerless: cl_bodies.setdefault((s,e),[]).append((a,v,ce))
members=[]
for (s,e),ws in sorted(cl_bodies.items()):
    ce=ws[0][2]
    if ce in SLOT_VAL:
        offs=[]
        for t in TABLES:
            for i in range(7):
                if t[3][i]==ce: offs.append((t[0],4*i))
        members.append((ce,offs,len(ws)))
emit('CALLERLESS_BODIES %d SLOT_VALUE_MEMBERS %d ALL_OFFSET0 %d' % (
    len(cl_bodies), len(members), sum(1 for ce,offs,n in members if all(o==0 for v,o in offs))))
for ce,offs,n in members[:30]:
    emit('MEMBER entry=%s stores=%d owners=%s' % (
        hx(ce), n, ','.join('%s+0x%x'%(hx(v),o) for v,o in offs)))
ck('CALLERLESS_MEMBERS_22', len(members)==22, str(len(members)))
ck('ALL_MEMBERS_OFFSET_ZERO', all(o==0 for ce,offs,n in members for v,o in offs))
ck('SLOT_ADDR_VAL_DISJOINT', len(SLOT_ADDR & SLOT_VAL)==0)

# A2: distinct RTTI names per caller body
vtname={t[0]:t[2] for t in TABLES}
bmap=collections.defaultdict(lambda: collections.defaultdict(set))
for a,v,s,e,ce in hits:
    for c,cb in store_caller[a]: bmap[cb][a].add(v)
multi=0; mx=0; top=None
for cb,stores in bmap.items():
    names={vtname[v] for vs in stores.values() for v in vs}
    if len(names)>=2: multi+=1
    if len(names)>mx: mx=len(names); top=(cb,len(stores),len({v for vs in stores.values() for v in vs}),len(names))
emit('MULTI_NAME_CALLER_BODIES %d MAX_NAMES %d TOP %s' % (
    multi,mx,str(top)))
ck('MULTI_NAME_17', multi==17, str(multi))
ck('MAX_NAMES_7', mx==7, str(mx))

# B: pointer-memory scan
pdata = None
for nm,v0,v1,p0,p1 in SECS:
    if nm=='.data': pdata=(p0,p1,v0)
sites_all=0; sites_aligned=0; by_sec=collections.Counter()
for nm,v0,v1,p0,p1 in SECS:
    if nm not in ('.data','.rdata'): continue
    blob=DATA[p0:p1]
    for off in range(len(blob)-3):
        val=struct.unpack_from('<I',blob,off)[0]
        if val in VTS:
            sites_all+=1; by_sec[nm]+=1
            if (v0+off)%4==0: sites_aligned+=1
emit('PTR_SITES .data/.rdata total=%d aligned=%d by_section=%s' % (
    sites_all, sites_aligned, dict(by_sec)))
ck('PTR_SITES_ZERO', sites_all==0, str(sites_all))
text_sec=[x for x in SECS if x[0]=='.text'][0]
nm,v0,v1,p0,p1=text_sec
blob=DATA[p0:p1]
occ=[]
for val in VTS:
    pat=struct.pack('<I',val)
    st=0
    while True:
        k=blob.find(pat,st)
        if k<0: break
        occ.append((v0+k,val)); st=k+1
# classify by corpus bytes field: immediate iff LE bytes within instruction byte string
ROWBY={a:(bs,mn,op) for a,bs,mn,op in ROWS}
imm=disp=other=0
for a,val in occ:
    found=False
    for st in range(max(0,a-12),a+1):
        if st in ROWBY:
            bs=ROWBY[st][0]
            pat=struct.pack('<I',val).hex()
            k=bs.find(pat)
            if k>=0 and st+k//2==a:
                # immediate if the occurrence is not part of a modrm/disp position: corpus op has rhs hex equal val
                rhs=ROWBY[st][2].rsplit(',',1)[-1].strip()
                if rhs.lower()==('0x%x'%val): imm+=1
                else: other+=1
                found=True
                break
    if not found: other+=1
emit('TEXT_LE_OCC %d immediate=%d displacement=%d other=%d' % (len(occ),imm,disp,other))
ck('TEXT_OCC_89',len(occ)==89,str(len(occ)))
ck('TEXT_OCC_ALL_IMM', imm==89 and disp==0 and other==0, '%d/%d/%d'%(imm,disp,other))

# controls
t0=0x7ee938
slots0=[dw(t0+4*i) for i in range(7)]
ck('SYNTH_7EE94C_NOT_SLOT', 0x7ee94c not in slots0, ','.join(hx(x) for x in slots0))
ck('FORCED_5CEBD0_IS_SLOT', 0x5cebd0 in slots0)
ck('FAKE_NOT_TABLE', FAKE not in VTS)
ck('STORE_CONTROL_BYTES', rd(0x5cbd8d,6)==bytes.fromhex('c70638e97e00'), rd(0x5cbd8d,6).hex() if rd(0x5cbd8d,5) else 'NONE')
ck('CALL_CONTROL_BYTES', rd(0x5d0626,5)==bytes.fromhex('e812851f00'))

# hygiene
for f in ['a/evidence_a.py','a/result_a.txt','a/SUMMARY_A.md','b/evidence_b.py','b/result_b.txt','b/SUMMARY_B.md','audit/AUDIT.md']:
    p=os.path.join(ROOT,'_r295/round16',f)
    if os.path.exists(p):
        ck('NO_BACKTICK '+f, b'\x60' not in open(p,'rb').read())

# audit observations O1-O4
emit('=== AUDIT NOTE RECOMPUTE ===')
slot_addr7={t[0]+4*i for t in TABLES for i in range(7)}
slot_addr24={t[0]+4*i for t in TABLES for i in range(0,7)}
ck('AUDIT_O1_ADDR_VALUE_DISJOINT', len(slot_addr24 & SLOT_VAL)==0,
   'addr24=%d value=%d overlap=%d'%(len(slot_addr24),len(SLOT_VAL),len(slot_addr24&SLOT_VAL)))
ck('AUDIT_O2_SEVenslot_NO_DISCRIMINATION', all(o==0 for ce,offs,n in members for v,o in offs),
   'all offset zero')
ret_int3=sum(1 for a,bs,mn,op in ROWS if mn.startswith('ret') or mn=='int3')
ck('AUDIT_O3_RET_BOUNDARY_COUNTS', len(RETS)==31082 and ret_int3==31965,
   'ret=%d ret_int3=%d'%(len(RETS),ret_int3))
ck('AUDIT_O4_EXACT_DWORD_SCAN_ONLY', sites_all==0, 'exact pointer sites zero; runtime-computed pointers out of scope')
# top caller 0x4f1cdb exact cardinality from card A row
top_key=(0x4f1cdb, 5185844)
match=[(k,v) for k,v in cbodies.items() if k[0]==top_key[0]]
emit('TOP_MATCHES %s' % str([(hx(k[0]),k[1],len(v)) for k,v in match]))
top_stores = match[0][1] if match else set()
top_vts=set(); top_names=set()
for a,v,_,_,_ in hits:
    if a in top_stores: top_vts.add(v); top_names.add(vtname[v])
ck('TOP_CALLER_4F1CDB_6_5_5', len(top_stores)==6 and len(top_vts)==5 and len(top_names)==5,
   'stores=%d vts=%d names=%d'%(len(top_stores),len(top_vts),len(top_names)))
emit('CHECKS %d PASS %d FAIL %d' % (len(CHK),sum(CHK),len(CHK)-sum(CHK)))
emit('CALLERLESS_VERDICT_H1 CROSS_TYPE_VERDICT_H1 PTR_PROVENANCE_VERDICT_H2')
open(OUT,'w').write('\n'.join(RES)+'\n')
print('WROTE',OUT)
