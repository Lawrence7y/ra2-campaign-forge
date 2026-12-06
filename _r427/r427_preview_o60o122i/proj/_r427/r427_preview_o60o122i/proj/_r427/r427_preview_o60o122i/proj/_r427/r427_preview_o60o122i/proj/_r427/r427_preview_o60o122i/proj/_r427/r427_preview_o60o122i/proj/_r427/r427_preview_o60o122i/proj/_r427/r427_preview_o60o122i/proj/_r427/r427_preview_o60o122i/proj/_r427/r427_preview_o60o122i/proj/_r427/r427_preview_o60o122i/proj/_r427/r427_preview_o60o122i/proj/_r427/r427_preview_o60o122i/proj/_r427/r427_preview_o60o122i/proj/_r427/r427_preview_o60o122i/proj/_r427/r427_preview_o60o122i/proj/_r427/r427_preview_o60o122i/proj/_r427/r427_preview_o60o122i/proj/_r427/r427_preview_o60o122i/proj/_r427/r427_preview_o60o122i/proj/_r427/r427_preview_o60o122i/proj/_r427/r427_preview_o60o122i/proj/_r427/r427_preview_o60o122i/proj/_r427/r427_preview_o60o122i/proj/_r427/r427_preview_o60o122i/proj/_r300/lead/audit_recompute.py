#!/usr/bin/env python3
"""R300 lead rule-D independent recompute of audit claims V1..V8. Static bytes only."""
import hashlib, re, sys
from collections import defaultdict
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT='/home/t628/projects/ra2-campaign-forge/'
BIN=ROOT+'ra2bench/gamemd.exe'; TSV=ROOT+'_r281_lead/insn.tsv'; SYM=ROOT+'out/reverse/symbols.json'
EXP={'bin':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
     'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
     'sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
checks=[]
def ck(name,cond,detail=''):
    checks.append((name,bool(cond),detail)); print(('PASS' if cond else 'FAIL'),name,detail)
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
for k,p in [('bin',BIN),('tsv',TSV),('sym',SYM)]:
    got=sha(p); ck('V1_sha_'+k,got==EXP[k],got)
pe=pefile.PE(BIN); IB=pe.OPTIONAL_HEADER.ImageBase
ck('V1_image_base',IB==0x400000,hex(IB))

# single TSV pass
rows=[]; addrs=[]; calls=defaultdict(list); glob=defaultdict(list)
G=['b78b8c','b78b90','87c584','b78b84','b78b94','b78b98','b78b9c']
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)!=4: continue
    try: a=int(p[0],16)
    except: continue
    b,m,o=p[1],p[2],p[3]
    rows.append((a,b,m,o)); addrs.append(a)
    low=o.lower()
    for g in G:
        if '0x'+g in low or '['+g+']' in low: glob[g].append(a)
    if m=='call' and len(b)==10 and b[:2].lower()=='e8':
        t=a+5+int.from_bytes(bytes.fromhex(b[2:]),'little',signed=True); calls[t].append(a)
ck('V1_tsv_lines',len(rows)==1392706,str(len(rows)))

# V2 callers
exp_call={0x7cf6b1:1,0x7cf6ed:0,0x7cf762:0,0x7cf768:0,0x7cf77f:1,0x7cf7bd:3,0x7cf7e8:3,0x7cf7be:0}
for va,n in exp_call.items(): ck('V2_callers_'+hex(va),len(calls[va])==n,f'{len(calls[va])} vs {n}')
ck('V2_callers_7cf7e8_addrs',sorted(calls[0x7cf7e8])==sorted([0x7c9406,0x7d0fd8,0x7d101c]),str([hex(x) for x in calls[0x7cf7e8]]))

# V3 global counts
exp_glob={'b78b8c':4,'b78b90':21,'87c584':5,'b78b84':3,'b78b94':16,'b78b98':13,'b78b9c':17}
for g,n in exp_glob.items(): ck('V3_glob_'+g,len(glob[g])==n,f'{len(glob[g])} vs {n}')
idx={a:i for i,a in enumerate(addrs)}
insn={a:(b,m,o) for a,b,m,o in rows}
for va in [0x7cf7ac,0x7cfaf8,0x7cfc08,0x7cfb63]:
    b,m,o=insn.get(va,('','','')); ck('V3_b8c_ref_'+hex(va),'b78b8c' in o.lower(),m+' '+o)
for va in [0x7cf79c,0x7cfb03,0x7cfae7,0x7cfdf5]:
    b,m,o=insn.get(va,('','','')); ck('V3_b90_ref_'+hex(va),'b78b90' in o.lower(),m+' '+o)

# V4 ret boundary: 0x7cfb12 c3, 0x7cfb13 55
pefun=lambda va,n: pe.get_data(va-IB,n)
ck('V4_ret_at_7cfb12',pefun(0x7cfb12,1)==b'\xc3')
ck('V4_next_push_7cfb13',pefun(0x7cfb13,1)==b'\x55')
for va in [0x7cfaf8,0x7cfb03,0x7cfb08]:
    # belongs to 0x7cf7e8 if nearest preceding ret is 0x7cfb12 itself (no ret between va and end)
    i=idx[va]; j=i
    prev_ret=None
    while j>=0:
        if rows[j][2]=='ret': prev_ret=rows[j][0]; break
        j-=1
    ck('V4_inside_7cf7e8_'+hex(va),prev_ret is not None and prev_ret<va,hex(prev_ret) if prev_ret else 'none')

# V5 getter/setter body bytes
body=pefun(0x7cf762,29).hex()
exp_body='a184c58700c38b4424043df8030000760333c0c36a01a384c5870058c3'
ck('V5_setter_body',body==exp_body,body)
for va in [0x7c9473,0x7d0f9a,0x7d339b]:
    b,m,o=insn.get(va,('','','')); ck('V5_bound_cmp_'+hex(va),m=='cmp' and '87c584' in o.lower(),m+' '+o)

# V6/V7 PE bytes cited
v6={0x7cf70c:'8d700c',0x7cf719:'ff36',0x7cf728:'ff7604',0x7cf72d:'ff359c8bb700',
    0x7cf733:'ffd5',0x7cf735:'83c614',0x7cf738:'43',0x7cf739:'3b1d948bb700',0x7cf73f:'7cce'}
for va,h in v6.items(): ck('V6_pe_'+hex(va),pefun(va,len(h)//2)==bytes.fromhex(h),h)
v7={0x7cfa97:'ff700c',0x7cfaac:'ff157c127e00',0x7cfabd:'8d0480',0x7cfac0:'c1e002',
    0x7cfae1:'ff0d948bb700',0x7cfae7:'3b05908bb700',0x7cfaef:'83e814',
    0x7cfaf8:'890d8c8bb700',0x7cfb03:'a3908bb700'}
for va,h in v7.items(): ck('V7_pe_'+hex(va),pefun(va,len(h)//2)==bytes.fromhex(h),h)

# V8 IAT + controls
iat={}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in d.imports:
        if imp.address in (0x7e1190,0x7e1278,0x7e127c,0x7e1290,0x7e1298):
            iat[imp.address]=d.dll.decode()+'!'+(imp.name.decode() if imp.name else 'ordinal')
exp_iat={0x7e1190:'KERNEL32.dll!HeapDestroy',0x7e1278:'KERNEL32.dll!HeapAlloc',
         0x7e127c:'KERNEL32.dll!HeapFree',0x7e1290:'KERNEL32.dll!VirtualFree',
         0x7e1298:'KERNEL32.dll!HeapCreate'}
ck('V8_iat',all(iat.get(k)==v for k,v in exp_iat.items()),str(iat))
for va,h in [(0x7cf7ac,'a38c8bb700'),(0x7cf7a3,'8325948bb70000'),(0x7cf7e8,'55'),(0x7cf6ed,'53')]:
    ck('V8_pos_'+hex(va),pefun(va,len(h)//2)==bytes.fromhex(h))
try: pefun(0xdeadbeef,1); neg=False
except Exception: neg=True
ck('V8_neg_fake_va',neg)
ck('V8_neg_fake_caller',len(calls[0x7cf7be])==0)

npass=sum(1 for _,c,_ in checks if c); nfail=len(checks)-npass
print(f'SELFCHECK total={len(checks)} PASS={npass} FAIL={nfail}')
sys.exit(0 if nfail==0 else 1)
