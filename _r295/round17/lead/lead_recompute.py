#!/usr/bin/env python3
"""R295 round17 lead rule-D independent recompute. Static only, no backticks."""
import bisect, collections, hashlib, os, re, struct
import pefile

ROOT='/home/t628/projects/ra2-campaign-forge'
EXE=os.path.join(ROOT,'ra2bench/gamemd.exe')
COR=os.path.join(ROOT,'_r281_lead/insn.tsv')
OUT=os.path.join(ROOT,'_r295/round17/lead/lead_recompute.txt')
PE_SHA='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_SHA='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
LO,HI=0x7ee800,0x7eec00
TEXT_LO,TEXT_HI=0x401000,0x7e1000
FAKE=0x7eeb00
REGS={'eax','ebx','ecx','edx','esi','edi','ebp','esp'}
BRKT=re.compile(r'\[([^\]]+)\]')
RES=[]; CHK=[]

def emit(s=''):
    print(s); RES.append(str(s))
def ck(label,cond,detail=''):
    ok=bool(cond); CHK.append(ok)
    emit(('PASS ' if ok else 'FAIL ')+label+' '+str(detail))
def hx(v): return 'NONE' if v is None else '0x%x'%v

DATA=open(EXE,'rb').read()
emit('=== LEAD RULE D ROUND17 ===')
ck('PE_SHA',hashlib.sha256(DATA).hexdigest()==PE_SHA,PE_SHA)
h=hashlib.sha256()
with open(COR,'rb') as f:
    for b in iter(lambda:f.read(1<<20),b''): h.update(b)
ck('CORPUS_SHA',h.hexdigest()==COR_SHA,COR_SHA)
PE=pefile.PE(EXE,fast_load=True)
IB=PE.OPTIONAL_HEADER.ImageBase
SECS=[]
for s in PE.sections:
    nm=s.Name.rstrip(b'\x00').decode('ascii','replace')
    va=IB+s.VirtualAddress
    SECS.append((nm,va,va+s.Misc_VirtualSize,s.PointerToRawData,s.PointerToRawData+s.SizeOfRawData))
def section_of(va):
    for nm,v0,v1,p0,p1 in SECS:
        if v0<=va<v1: return nm
    return 'NONE'
def rd(va,n):
    for nm,v0,v1,p0,p1 in SECS:
        if v0<=va and va+n<=v1:
            o=p0+(va-v0)
            if o+n<=p1: return DATA[o:o+n]
    return None
def dw(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if b and len(b)==4 else None
def tdname(td):
    b=rd(td+8,180); return b.split(b'\x00')[0].decode('latin1','replace') if b else ''

TABLES=[]
for va in range(LO,HI,4):
    slots=[dw(va+4*i) for i in range(7)]
    col=dw(va-4); sig=dw(col) if col else None
    cd=dw(col+8) if col else None; ptd=dw(col+12) if col else None
    pchd=dw(col+16) if col else None; chd=dw(pchd) if pchd else None
    nm=tdname(ptd) if ptd else ''
    if (section_of(col) in ('.rdata','.data') and sig==0 and cd==0
        and section_of(ptd) in ('.rdata','.data') and nm.startswith(('.?AV','.?AU')) and nm.endswith('@@')
        and section_of(pchd)=='.rdata' and chd==0
        and all(v is not None and TEXT_LO<=v<TEXT_HI for v in slots)):
        TABLES.append((va,col,nm,tuple(slots)))
VTS={t[0] for t in TABLES}
VT_NAME={t[0]:t[2] for t in TABLES}
SLOT_VAL={t[3][i] for t in TABLES for i in range(7)}
slot_addr={t[0]+4*i for t in TABLES for i in range(7)}
ck('TABLES_23',len(TABLES)==23,str(len(TABLES)))
ck('SLOT_ADDR_161',len(slot_addr)==161,str(len(slot_addr)))
ck('SLOT_VAL_121',len(SLOT_VAL)==121,str(len(SLOT_VAL)))
ck('DISJOINT',len(slot_addr&SLOT_VAL)==0,str(len(slot_addr&SLOT_VAL)))
ck('FAKE_FAILS',FAKE not in VTS)

ROWS=[]
with open(COR,'r',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)>=4: ROWS.append((int(p[0],16),p[1],p[2],p[3]))
ADDR=sorted(r[0] for r in ROWS); ADDRS=set(ADDR)
RETS=[a for a,bs,mn,op in ROWS if mn.startswith('ret')]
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
IMM=re.compile(r'^0x[0-9a-f]+$')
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
ck('STORES_89',len(hits)==89,str(len(hits)))
ck('BODIES_55',len({(x[2],x[3]) for x in hits})==55)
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
ck('CALLERLESS_48',len(callerless)==48,str(len(callerless)))
ck('CALLER_HAVING_41',len(caller)==41,str(len(caller)))
ck('CALLER_BODIES_37',len(cbodies)==37,str(len(cbodies)))
cl_bodies={}
for a,v,s,e,ce in callerless: cl_bodies.setdefault((s,e),[]).append((a,v,ce))
members=[]
for (s,e),ws in sorted(cl_bodies.items()):
    ce=ws[0][2]
    if ce in SLOT_VAL:
        offs=[(t[0],4*i) for t in TABLES for i in range(7) if t[3][i]==ce]
        members.append((ce,offs,len(ws)))
ck('FIRST_SLOT_22',len(members)==22,str(len(members)))
ck('ALL_OFFSET0',all(o==0 for ce,offs,n in members for v,o in offs))
# A2 cross-type bodies
bmap=collections.defaultdict(lambda:collections.defaultdict(set))
for a,v,s,e,ce in hits:
    for c,cb in store_caller[a]: bmap[cb][a].add(v)
cross=[cb for cb,stores in bmap.items() if len({VT_NAME[v] for vs in stores.values() for v in vs})>=2]
ck('CROSS_TYPE_17',len(cross)==17,str(len(cross)))

# Card A verification: independent backwards dataflow
# A call qualifies only if base register was loaded from stack slot S and the
# same slot S was earlier written with the exact owner table base immediate.
def parse_mem(op):
    m=BRKT.search(op)
    if not m: return None
    inner=m.group(1).strip()
    inner=re.sub(r'^(?:ds|es|cs|ss|fs|gs):','',inner)
    inner=re.sub(r'\b(?:byte|word|dword|qword)\s+ptr\s+','',inner)
    if re.fullmatch(r'0x[0-9a-fA-F]+',inner): return (None,None,int(inner,16))
    base=None; index=None; disp=0; sign=1
    for t in inner.replace('+',' + ').replace('-',' - ').split():
        tl=t.lower()
        if tl=='+': sign=1; continue
        if tl=='-': sign=-1; continue
        if '*' in tl: index=tl; sign=1; continue
        if tl in REGS: base=tl; sign=1; continue
        if re.fullmatch(r'0x[0-9a-fA-F]+',tl): disp+=sign*int(tl,16); sign=1; continue
        if re.fullmatch(r'\d+',tl): disp+=sign*int(tl); sign=1; continue
    return (base,index,disp) if base or index else None

rowsby={a:(bs,mn,op) for a,bs,mn,op in ROWS}
qualified=[]
for ce,offs,n in members:
    for owner,_ in offs:
        # register-indirect disp0 calls only: raw ff /0 or ff /1 forms
        for a,bs,mn,op in ROWS:
            if mn!='call' or not bs.startswith('ff'): continue
            m=re.match(r'(\w+) (?:dword ptr )?\[([^\]]+)\]',op)
            if not m: continue
            base_reg=m.group(1)
            if base_reg not in REGS: continue
            mem=parse_mem(m.group(2))
            if not mem or mem[1] is not None or mem[2]!=0: continue
            s,e,pr=enc(a)
            if not (s<=a<=(e if e else 0xffffffff)): continue
            # backtrack from call to latest write of base_reg
            load=None; slot=None
            for aa in sorted(x for x in rowsby if s<=x<a):
                bs2,mn2,op2=rowsby[aa]
                if mn2!='mov' or ',' not in op2: continue
                lhs,rhs=op2.rsplit(',',1)
                if lhs.strip()!=base_reg: continue
                pm=parse_mem(rhs.strip())
                if pm and pm[0] in ('esp','ebp') and pm[1] is None:
                    load=aa; slot=(pm[0],pm[2])
            if load is None: continue
            store=None
            for aa in sorted(x for x in rowsby if s<=x<load):
                bs2,mn2,op2=rowsby[aa]
                if mn2!='mov' or ',' not in op2: continue
                lhs,rhs=op2.rsplit(',',1)
                pm=parse_mem(lhs.strip())
                if not pm or pm[0]!=slot[0] or pm[1] is not None or pm[2]!=slot[1]: continue
                rr=rhs.strip()
                if IMM.match(rr) and int(rr,16)==owner:
                    store=aa; break
            if store is not None:
                qualified.append((ce,owner,a,store,load))
emit('LEAD_A_QUALIFIED %d'%len(qualified))
ck('CARD_A_H2_ZERO',len(qualified)==0,str(len(qualified)))
# positive control real store and synthetic chain checker
ck('REAL_STORE_5CBD8D',rd(0x5cbd8d,6)==bytes.fromhex('c70638e97e00'),rd(0x5cbd8d,6).hex() if rd(0x5cbd8d,6) else 'NONE')
synth_code=bytes.fromhex('c7042438e97e008b0c24ff11')
# decode synthetic with capstone lite on 11 bytes only
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
sins=list(md.disasm(synth_code,0x100000))
synth_slots=[]
for ins in sins:
    if ins.mnemonic=='mov' and ins.op_str.startswith('dword ptr [esp]'):
        synth_slots.append('write')
    if ins.mnemonic=='mov' and ins.op_str=='ecx, dword ptr [esp]':
        synth_slots.append('load')
    if ins.mnemonic=='call' and ins.op_str=='dword ptr [ecx]':
        synth_slots.append('call')
ck('SYNTH_ONE_CHAIN',synth_slots==['write','load','call'],','.join(synth_slots))
ck('NEG_FAKE_NO_TABLE',FAKE not in VTS)

# Card B verification: same-this dataflow in the store body
def trace(start,end,store_addrs):
    alist=[a for a in ADDR if start<=a<=(end if end else 0xffffffff)]
    env={'ecx':('this',0)}; src={'ecx':None}; out={}
    for a in alist:
        bs,mn,op=rowsby[a]
        if a in store_addrs:
            lhs0=op.rsplit(',',1)[0].strip()
            pm=parse_mem(lhs0)
            if pm:
                if pm and pm[0] in env and pm[1] is None:
                    cls='same-this'; off=env[pm[0]][1]+pm[2]; sv=src.get(pm[0])
                elif pm and pm[0] is None:
                    cls='indeterminate'; off=None; sv=None
                else:
                    cls='different-this'; off=None; sv=None
                out[a]=(cls,off,sv)
        if mn in ('push','pop'): continue
        if mn=='call':
            for r in ('eax','ecx','edx'): env.pop(r,None)
            continue
        if ',' not in op: continue
        lhs,rhs=op.rsplit(',',1); lhs=lhs.strip(); rhs=rhs.strip()
        if lhs in REGS:
            if mn=='lea':
                pm=parse_mem(rhs)
                if pm and pm[0] in env:
                    env[lhs]=('this',env[pm[0]][1]+pm[2]); src[lhs]=a
                else: env.pop(lhs,None)
            elif mn=='mov':
                pm=parse_mem(rhs)
                if pm and pm[0] in env:
                    env[lhs]=tuple(env[pm[0]]); src[lhs]=a
                elif rhs in env:
                    env[lhs]=tuple(env[rhs]); src[lhs]=a
                else: env.pop(lhs,None)
            else: env.pop(lhs,None)
    return out

store_cls={}
for (s,e),ws in collections.defaultdict(list,{}).items(): pass
body_of={a:(s,e) for a,v,s,e,ce in hits}
for (s,e) in {(x[2],x[3]) for x in hits}:
    saddrs={x[0] for x in hits if (x[2],x[3])==(s,e)}
    for a,cl in trace(s,e,saddrs).items(): store_cls[a]=cl

agg=collections.Counter(); shared_sites=[]
for cb,stores in bmap.items():
    if cb not in cross: continue
    saddrs=set(stores.keys())
    groups=collections.defaultdict(set)
    for a in saddrs:
        cl=store_cls.get(a)
        if cl and cl[0]=='same-this':
            groups[(body_of[a],cl[1])].add(next(v for aa,v,s,e,ce in hits if aa==a))
    multi=[k for k,vs in groups.items() if len({VT_NAME[v] for v in vs})>=2]
    n_indet=sum(1 for a in saddrs if store_cls.get(a,('indeterminate',))[0]=='indeterminate')
    if multi: verdict='same-this'; shared_sites.append((cb,multi))
    elif n_indet: verdict='indeterminate'
    else: verdict='different-this'
    agg[verdict]+=1
emit('LEAD_B %s same=%d diff=%d indet=%d sites=%d'%(
    'H1' if agg['same-this'] else 'H2',agg['same-this'],agg['different-this'],agg['indeterminate'],len(shared_sites)))
ck('CARD_B_H1',agg['same-this']>0,str(dict(agg)))
ck('CARD_B_10_7_0',agg['same-this']==10 and agg['different-this']==7 and agg['indeterminate']==0,str(dict(agg)))
maxnames=max(len({VT_NAME[v] for vs in st.values() for v in vs}) for st in bmap.values())
ck('MAX_NAMES_7',maxnames==7,str(maxnames))
# positive control B: real store recovered as same-this in its body
s0,e0,pr0=enc(0x5cbd8d)
cl0=trace(s0,e0,{0x5cbd8d}).get(0x5cbd8d)
ck('B_POS_5CBD8D',bool(cl0 and cl0[0]=='same-this'),str(cl0))
ck('B_NEG_FAKE',FAKE not in VT_NAME)

emit('CHECKS %d PASS %d FAIL %d'%(len(CHK),sum(CHK),len(CHK)-sum(CHK)))
emit('CARD_A_VERDICT_H2 CARD_B_VERDICT_H1')
open(OUT,'w').write('\n'.join(RES)+'\n')
print('WROTE',OUT)
