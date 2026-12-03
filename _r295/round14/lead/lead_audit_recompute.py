#!/usr/bin/env python3
"""Rule D: lead recompute of round14 audit headline and contradictions."""
import hashlib,os,re,struct,sys
import pefile
R='/home/t628/projects/ra2-campaign-forge'
D=open(R+'/ra2bench/gamemd.exe','rb').read()
P=pefile.PE(R+'/ra2bench/gamemd.exe',fast_load=True); IB=P.OPTIONAL_HEADER.ImageBase
S=[(s.Name.rstrip(b'\x00').decode(),IB+s.VirtualAddress,IB+s.VirtualAddress+s.Misc_VirtualSize,s.PointerToRawData,s.PointerToRawData+s.SizeOfRawData) for s in P.sections]
def sec(v):
    for n,a,b,p0,p1 in S:
        if a<=v<b: return n
    return 'NONE'
def rd(v,n):
    for nm,a,b,p0,p1 in S:
        if a<=v<b:
            off=p0+(v-a)
            if off>=p0 and off+n<=p1: return D[off:off+n]
    return None
def dw(v):
    b=rd(v,4); return struct.unpack('<I',b)[0] if b and len(b)==4 else None
def td(t):
    b=rd(t+8,180) if t is not None else None
    return b.split(b'\x00')[0].decode('latin1','replace') if b else ''
def ok(v):
    col=dw(v-4)
    if col is None or sec(col) not in ('.rdata','.data'): return False
    name=td(dw(col+12)); pchd=dw(col+16)
    slots=[dw(v+4*i) for i in range(7)]
    return (dw(col)==0 and dw(col+8)==0 and name.startswith(('.?AV','.?AU')) and name.endswith('@@')
            and sec(dw(col+12)) in ('.rdata','.data') and sec(pchd)=='.rdata' and dw(pchd)==0
            and all(x is not None and 0x401000<=x<0x7E1000 for x in slots))
T=[v for v in range(0x7EE800,0x7EEC00,4) if ok(v)]
G={v+o for v in T for o in (0,4,8,12,16,20,24)}
# 86 seven-text-slot addresses and the MSEngine near miss.
seven_text=[v for v in range(0x7EE800,0x7EEC00,4) if all(dw(v+4*i) is not None and 0x401000<=dw(v+4*i)<0x7E1000 for i in range(7))]
near=[v for v in range(0x7EE800,0x7EEC00,4) if v not in T and (lambda c: c is not None and sec(c) in ('.rdata','.data') and dw(c)==0 and dw(c+8)==0 and sec(dw(c+12)) in ('.rdata','.data') and td(dw(c+12)).startswith('.?AV') and td(dw(c+12)).endswith('@@') and sec(dw(c+16))=='.rdata' and dw(dw(c+16))==0)(dw(v-4))]
H=hashlib.sha256(); rows=hits=vst=0; abs_ops=[]; c705=0; a3=0; textbytes=0; r13_bases=set(); r13_indirect=0; r13_abs=0
CAND=re.compile(r'\[(0x[0-9a-f]+)\]')
IMM=re.compile(r'^0x[0-9a-f]+$')
ABS_DEST=re.compile(r'^\[(0x[0-9a-f]+)\]$')
for line in open(R+'/_r281_lead/insn.tsv','rb'):
    H.update(line); rows+=1
    p=line.rstrip(b'\n').decode('utf-8','replace').split('\t')
    if len(p)<4: continue
    op=p[3].strip()
    if ',' not in op: continue
    lhs,rhs=op.rsplit(',',1); lhs=lhs.strip(); rhs=rhs.strip()
    m=CAND.search(lhs)
    if m:
        addr=int(m.group(1),16)
        if addr in G: hits+=1; abs_ops.append((int(p[0],16),p[2],op))
    if IMM.match(rhs):
        v=int(rhs,16)
        if v in G: vst+=1
        if v in set(T):
            r13_bases.add(v)
            if ABS_DEST.match(lhs): r13_abs+=1
            elif 'ptr [' in lhs: r13_indirect+=1
# raw encoding context over .text virtual range
tsec=[s for s in S if s[0]=='.text'][0]
text=D[tsec[3]:tsec[4]]
textbytes=len(text)
c705=text.count(b'\xc7\x05'); a3=text.count(b'\xa3')
slot_enc=sum(text.count(b'\xc7\x05'+struct.pack('<I',g)) for g in G)
a3_enc=sum(text.count(b'\xa3'+struct.pack('<I',g)) for g in G)
C=[]
def ck(label,cond,detail=''):
    C.append(bool(cond)); print(('PASS' if cond else 'FAIL'),label,detail)
print('INPUT_T',len(T),'INPUT_G',len(G),'SEVEN_TEXT',len(seven_text),'NEAR_MISS',[hex(v) for v in near])
print('CORPUS_ROWS',rows,'SLOT_ABS_DEST_HITS',hits,'SLOT_VALUE_STORES',vst,'CORPUS_SHA',H.hexdigest())
print('ABS_OP_IN_RANGE',abs_ops)
print('RAW_C705_TOTAL',c705,'RAW_A3_TOTAL',a3,'SLOT_ENC_C705',slot_enc,'SLOT_ENC_A3',a3_enc,'TEXT_BYTES',textbytes)
print('R13_BASE_ADDRS',len(r13_bases),'INDIRECT',r13_indirect,'ABS',r13_abs)
ck('HEADLINE_T23',len(T)==23,str(len(T)))
ck('HEADLINE_G161',len(G)==161,str(len(G)))
ck('SEVEN_TEXT86',len(seven_text)==86,str(len(seven_text)))
ck('NEAR_MISS_MSEngine',near==[0x7EEBD4],str([hex(v) for v in near]))
ck('CORPUS_LINES',rows==1392706,str(rows))
ck('CORPUS_SHA',H.hexdigest()=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',H.hexdigest())
ck('HEADLINE_HITS0',hits==0,str(hits))
ck('HEADLINE_VALUE_STORES89',vst==89,str(vst))
ck('ABS_OPS_ALL_READS',all(op[1] in ('fdiv','fld','fmul') for op in abs_ops),str(len(abs_ops)))
ck('ENC_C705_SLOT_ZERO',slot_enc==0,str(slot_enc))
ck('ENC_A3_SLOT_ZERO',a3_enc==0,str(a3_enc))
ck('ENC_CONTROLS_NONZERO',c705>0 and a3>0,'c705=%d a3=%d'%(c705,a3))
ck('R13_89_INDIRECT',r13_abs==0 and r13_indirect==89,'%d/%d'%(r13_abs,r13_indirect))
# C1 self-attestation defects
A=open(R+'/_r295/round14/a/result_a.txt','rb').read()
B=open(R+'/_r295/round14/b/result_b.txt','rb').read()
sha=lambda b:hashlib.sha256(b).hexdigest()
recA=re.search(rb'SHA256 result_a\.txt ([0-9a-f]{64})',A).group(1).decode()
recB=re.search(rb'SHA256 result_b\.txt ([0-9a-f]{64})',B).group(1).decode()
print('C1_A_DISK',sha(A),'REC',recA,'PREFIX_MATCH',any(sha(A[:i])==recA for i in range(len(A)+1)))
print('C1_B_DISK',sha(B),'REC',recB,'PREFIX6330',sha(B[:6330])==recB,'PREFIX_MATCH',any(sha(B[:i])==recB for i in range(len(B)+1)))
ck('C1_A_MISMATCH',sha(A)!=recA and not any(sha(A[:i])==recA for i in range(len(A)+1)))
ck('C1_B_PREFIX6330',sha(B)!=recB and sha(B[:6330])==recB)
# C2 vacuous checks (static audit of lead script source)
L=open(R+'/_r295/round14/lead/lead_recompute.py',encoding='utf-8').read()
ck('C2_TAUTOLOGY_PRESENT',"hits.append((a,bs,mn,op,vt,off,v,'absolute_memory_destination',s,e))" in L and "CTRL_ALL_ABSOLUTE_DESTINATIONS" in L)
# C3 negative control is in target set
ck('C3_NEG_IN_TARGET_SET',0x7EEB00 in G and 0x7EEAF4 in T)
# C4 raw-byte context not independent: 89 rows with target dwords as immediate values all register-indirect
ck('C4_SAME_89',vst==89 and r13_indirect==89)
print('LEAD_AUDIT_RECOMPUTE_DONE')
sys.exit(1 if not all(C) else 0)
