#!/usr/bin/env python3
"""R346 lead rule-D recompute of card A and card B claims. One TSV pass, one PE pass."""
import hashlib, os, re, struct, sys, pefile
ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'; PEP=ROOT+'/ra2bench/gamemd.exe'
EXP_TSV='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
ok=[];bad=[]
def chk(label,cond):
    (ok if cond else bad).append(label); print(('PASS ' if cond else 'FAIL ')+label)
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        while True:
            b=f.read(1<<20)
            if not b: break
            h.update(b)
    return h.hexdigest()
chk('TSV_SHA',sha(TSV)==EXP_TSV); chk('PE_SHA',sha(PEP)==EXP_PE)
pe=pefile.PE(PEP,fast_load=False)
imagebase=pe.OPTIONAL_HEADER.ImageBase
imports={}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll=e.dll.decode('utf-8','replace')
    for imp in e.imports:
        name=imp.name.decode('utf-8','replace') if imp.name else None
        imports[imp.address]=(dll,name,imp.hint)
print('IMP_7e1278',imports.get(0x7e1278))
print('IMP_7e127c',imports.get(0x7e127c))
chk('IAT_7e1278_HEAPALLOC',imports.get(0x7e1278,('',''))[1]=='HeapAlloc')
chk('IAT_7e127c_HEAPFREE',imports.get(0x7e127c,('',''))[1]=='HeapFree')
rows={}; order=[]; nlines=nfail=0
with open(TSV,encoding='utf-8',errors='replace') as f:
    for line in f:
        nlines+=1; p=line.rstrip('\n').split('\t')
        if len(p)<4: nfail+=1; continue
        try: a=int(p[0],16); bytes.fromhex(p[1])
        except Exception: nfail+=1; continue
        if a in rows: nfail+=1; continue
        rows[a]=(p[1].lower(),p[2],p[3]); order.append(a)
order.sort()
chk('TSV_ROWS',nlines==1392706 and nfail==0 and len(rows)==1392706)
def isret(a): return rows.get(a,('','',''))[1].startswith('ret')
def body_of(target):
    i=order.index(target)
    j=i-1
    while j>=0 and not isret(order[j]): j-=1
    start=order[j+1] if j>=0 else order[0]
    k=i
    while k<len(order) and not isret(order[k]): k+=1
    return start,order[k],k-j
def dec_rel32(a):
    b,mn,_=rows.get(a,('',''))
    if mn not in ('call','jmp') or not b.startswith(('e8','e9')) or len(b)<10: return None
    return (a+5+struct.unpack('<i',bytes.fromhex(b[2:10]))[0])&0xffffffff
def iat_target(a):
    b=rows.get(a,('',''))[0]
    if b.startswith('ff15') or b.startswith('ff16'):
        return struct.unpack('<I',bytes.fromhex(b[4:12]))[0]
    return None
# A card
A_T=0x7c9484; A_C=0x7cfb13
ast,aend,arows=body_of(A_T)
print('A_BODY %x..%x rows=%d'%(ast,aend,arows))
chk('A_BODY_RANGE',ast==0x7c946e and aend==0x7c94bb)
chk('A_BODY_ROWS',arows==30)
abody=[a for a in order if ast<=a<=aend]
chk('A_TARGET_IN_BODY',A_T in abody and rows[A_T][0]=='e88a660000' and rows[A_T][2]=='0x7cfb13')
aedges=[(a,dec_rel32(a),rows[a][0]) for a in abody if dec_rel32(a) is not None]
print('A_DIRECT_EDGES',[(hex(a),hex(t),b) for a,t,b in aedges])
chk('A_DIRECT_EDGE_COUNT',len(aedges)==3)
chk('A_CALL_TO_CALLEE',(A_T,A_C,'e88a660000') in aedges)
aiat=[(a,iat_target(a)) for a in abody if iat_target(a)]
print('A_IAT_CALLS',[(hex(a),hex(t)) for a,t in aiat])
chk('A_ONE_IAT_HEAPALLOC',aiat==[(0x7c94b3,0x7e1278)])
for g in (0xb78b88,0xb78b90,0xb78b98):
    hits=[a for a in abody if ('%x'%g) in rows[a][2].lower()]
    chk('A_TRACKED_ZERO_%x'%g,not hits)
callers=[a for a in order if dec_rel32(a)==A_C]
print('A_CALLEE_CALLERS',[hex(a) for a in callers])
chk('A_CALLEE_THREE_CALLERS',callers==[0x7c9484,0x7d0fb6,0x7d33ab])
# B card
ranges={'B1':(0x7cf79c,0x7cf7bc),'B2':(0x7cf7e8,0x7cfb12),'B3':(0x7cfb13,0x7cfe1b)}
expect_counts={'B1':7,'B2':264,'B3':275}
for rid,(lo,hi) in ranges.items():
    body=[a for a in order if lo<=a<=hi]
    print('%s_BODY %x..%x rows=%d'%(rid,lo,hi,len(body)))
    chk(rid+'_ROW_COUNT',len(body)==expect_counts[rid])
    ic=[(a,iat_target(a)) for a in body if iat_target(a)]
    print(rid+'_IAT',[(hex(a),hex(t),imports.get(t)) for a,t in ic])
    if rid=='B2':
        chk('B2_ONLY_HEAPFREE',ic==[(0x7cfaac,0x7e127c)] and imports[0x7e127c][1]=='HeapFree')
    else:
        chk(rid+'_ZERO_IAT',not ic)
    wr={0xb78b88:[],0xb78b90:[],0xb78b98:[]}
    for a in body:
        b,mn,op=rows[a]
        for g in wr:
            if ('%x'%g) in op.lower():
                dst=op.split(',',1)[0].strip()
                if ('%x'%g) in dst.lower() and '[' in dst and mn in ('mov','and','or','add','sub','xor','inc','dec'):
                    wr[g].append((a,b,mn))
    print(rid+'_WRITES',{hex(g):[(hex(a),b,mn) for a,b,mn in v] for g,v in wr.items() if v})
    if rid=='B1': chk('B1_GUARD_CLEAR_ONLY',wr[0xb78b90]==[(0x7cf79c,'8325908bb70000','and')] and not wr[0xb78b88] and not wr[0xb78b98])
    if rid=='B2': chk('B2_TWO_MOV_WRITES',wr[0xb78b90]==[(0x7cfb03,'a3908bb700','mov')] and wr[0xb78b88]==[(0x7cfb08,'8935888bb700','mov')] and not wr[0xb78b98])
    if rid=='B3': chk('B3_GUARD_CLEAR_ONLY',wr[0xb78b90]==[(0x7cfe08,'8325908bb70000','and')] and not wr[0xb78b88] and not wr[0xb78b98])
# fake controls
for a in (0x7c9485,0x7cfb14,0x7d02bf,0x7d02c6): chk('FAKE_E8_ZERO_%x'%a,all(dec_rel32(x)!=a for x in order))
pe.close()
print('POSITIVE=%d NEGATIVE=%d TOTAL=%d'%(len(ok),len(bad),len(ok)+len(bad)))
print('ALL_LEAD_ASSERTIONS_PASS=%s'%(not bad))
sys.exit(1 if bad else 0)
