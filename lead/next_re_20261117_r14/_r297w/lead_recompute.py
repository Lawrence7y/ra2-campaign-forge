#!/usr/bin/env python3
# R297W lead rule-D independent recomputation. One process, streaming TSV + PE.
import hashlib, re, struct, json, os
from collections import Counter
ROOT='/home/t628/projects/ra2-campaign-forge'
TSV=ROOT+'/_r281_lead/insn.tsv'; PE=ROOT+'/ra2bench/gamemd.exe'; SYM=ROOT+'/out/reverse/symbols.json'
EXPECT={'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
        'pe':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'}
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()
def hx(s):
    m=re.search(r'0x[0-9a-fA-F]+|[0-9a-fA-F]{6,8}',s)
    return int(m.group(0),16) if m else None
img=open(PE,'rb').read(); sym=json.load(open(SYM,encoding='utf-8',errors='replace'))
rows=[]
with open(TSV,encoding='utf-8') as f:
    for l in f:
        p=l.rstrip('\n').split('\t')
        if len(p)>=4: rows.append((int(p[0],16),bytes.fromhex(p[1]),p[2],p[3]))
rmap={r[0]:r for r in rows}; addresses=[r[0] for r in rows]
# PE section minimal
e_lfanew=struct.unpack_from('<I',img,0x3c)[0]
nsec=struct.unpack_from('<H',img,e_lfanew+6)[0]; optsz=struct.unpack_from('<H',img,e_lfanew+20)[0]
ib=struct.unpack_from('<I',img,e_lfanew+24+28)[0]
secs=[]
for i in range(nsec):
    o=e_lfanew+24+optsz+40*i
    name=img[o:o+8].rstrip(b'\0').decode('ascii','replace')
    vs,va,rs,ro=struct.unpack_from('<IIII',img,o+8)
    secs.append((name,ib+va,vs,ro,rs))
def rd(va,n):
    for name,sva,vs,ro,rs in secs:
        if sva<=va<sva+vs:
            off=ro+(va-sva)
            if off+n<=len(img) and off+n<=ro+rs: return img[off:off+n]
    return b''
def d32(va):
    b=rd(va,4)
    return struct.unpack('<I',b)[0] if len(b)==4 else 0
print('INPUT tsv_sha',sha(TSV),sha(TSV)==EXPECT['tsv'])
print('INPUT pe_sha',sha(PE),sha(PE)==EXPECT['pe'],'sym_sha',sha(SYM),'sym_bytes',os.path.getsize(SYM),'imagebase',hex(ib),'sections',nsec)
# Q1 calls and rets
LO,HI=0x49db00,0x49e3a9
calls=[r for r in rows if LO<=r[0]<=HI and r[2]=='call' and re.search(r'0x[0-9a-fA-F]+',r[3])]
tgt=[]
for r in calls:
    m=re.search(r'0x([0-9a-fA-F]+)',r[3]); tgt.append(int(m.group(1),16) if m else None)
c=Counter(tgt); targets=sorted(k for k in c if k)
print('Q1 calls_total',len(calls),'unique_targets',len(targets),'counts',[(hex(t) if t else 'None',n) for t,n in sorted(c.items(),key=lambda kv: kv[0] if kv[0] is not None else -1)])
nonc2=[]; imm_by_t={}
for t in targets:
    cand=[r for r in rows if r[0]>=t and r[0]<t+0x1000 and r[2]=='ret']
    if not cand: nonc2.append((hex(t),'NO_RET')); continue
    r=cand[0]; pe=rd(r[0],3); ok=bytes(r[1][:2])==pe[:2]
    if pe[:1]==b'\xc2' and len(pe)>=3: imm_by_t[t]=struct.unpack('<H',pe[1:3])[0]
    else: nonc2.append((hex(t),r[2],r[1].hex(),pe.hex(),ok))
print('Q1 non_c2_targets',[(h,op,b,pe) for h,op,b,pe,ok in nonc2 if pe.startswith('c3')],'c3_count',sum(1 for _,_,_,pe,_ in nonc2 if pe.startswith('c3')),'c2_count',len(imm_by_t),'imm16_sum_weighted',sum(imm_by_t[t]*c[t] for t in imm_by_t))
# Q2 vtables
for va in (0x7e5c24,0x7e5c04):
    rtti=d32(va-4); slot=d32(va)
    classes=sym.get('classes',{})
    needle=('%08X'%rtti).upper()
    hits=[k for k,v in classes.items() if str(v.get('col_va','')).upper()==needle or str(v.get('vtable_va','')).upper()==('%08X'%va).upper()]
    print('Q2 vtable',hex(va),'rtti',hex(rtti),'slot0',hex(slot),'symbols',hits[:4],'rtti_raw32',rd(rtti,32).hex())
known={0x49ee10,0x49f040,0x49eff0,0x49efa0}
print('Q1 residual_model imm16_total',sum(imm_by_t[t]*c[t] for t in imm_by_t),'early_-16_plus',-16+sum(imm_by_t[t]*c[t] for t in imm_by_t),'final_residuals_plus',[r+sum(imm_by_t[t]*c[t] for t in imm_by_t) for r in (-20,-28,-36,-44,-52,-60)])
print('Q2 slot0_sets',[(hex(d32(v)),d32(v) in known) for v in (0x7e5c24,0x7e5c04)],'known',sorted(hex(x) for x in known))
# controls
for d,name in [('cardA','SUMMARY_A.md'),('cardB','SUMMARY_B.md')]:
    for f in ('evidence.py','result.txt',name):
        fp=ROOT+'/lead/next_re_20261117_r14/_r297w/'+d+'/'+f
        print('ARTIFACT',d,f,sha(fp))
for h in ('0x431b80','0x43ae50','0x7b4620','0x7c8e17','0x7c8ef4','0x7c9cc2','0x7ca489'):
    b=rd(int(h,16),3)
    hit=[r for r in rows if r[0]==int(h,16)]
    print('CTRL_C3',h,'pe_at_target',b.hex(),'first_ret',[(hex(r[0]),r[1].hex()) for r in rows if r[0]>=int(h,16) and r[0]<int(h,16)+0x1000 and r[2]=='ret'][:1],'tsv_first',(hit[0][1].hex(),hit[0][2]) if hit else None)
print('CTRL fake_vtable_7e5c08 slot0',hex(d32(0x7e5c08)),'in_known',d32(0x7e5c08) in known)
pos=0x49db13; pr=rmap[pos]; print('CTRL pos_call',hex(pos),pr[1].hex(),pr[2],pr[3],'pe',rd(pos,len(pr[1])).hex())
fake=0x49db14; print('CTRL neg_fake_call',hex(fake),rd(fake,5).hex())
