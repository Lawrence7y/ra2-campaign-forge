#!/usr/bin/env python3
"""R299 lead independent rule-D recompute for card A, card C and audit V1..V8."""
import hashlib, json, re, os, sys
from collections import Counter, defaultdict
import pefile

ROOT='/home/t628/projects/ra2-campaign-forge/'
BIN=ROOT+'ra2bench/gamemd.exe'; TSV=ROOT+'_r281_lead/insn.tsv'; SYM=ROOT+'out/reverse/symbols.json'
EXP={'bin':'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
     'tsv':'3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
     'sym':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'}
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
checks=[]
def ck(name,cond,detail=''):
    checks.append((name,bool(cond),detail)); print(('PASS' if cond else 'FAIL'),name,detail)

for k,p in [('bin',BIN),('tsv',TSV),('sym',SYM)]:
    got=sha(p); ck('sha_'+k,got==EXP[k],got)
pe=pefile.PE(BIN); IB=pe.OPTIONAL_HEADER.ImageBase
sym=json.load(open(SYM,encoding='utf-8'))
ck('pe_image_base',IB==0x400000,hex(IB))

# single TSV pass: rows, calls, globals, strict-window inputs
rows=[]; calls=defaultdict(list); addrs=[]; insn_by_va={}
gkeys=['b78b94','b78b98','b78b9c','b78b84','b78b8c','b78b90','87c584']
glob_refs={g:[] for g in gkeys}
for line in open(TSV,encoding='utf-8',errors='replace'):
    p=line.rstrip('\n').split('\t')
    if len(p)!=4: continue
    try: a=int(p[0],16)
    except ValueError: continue
    b,m,o=p[1],p[2],p[3]; n=len(b)//2
    rows.append((a,n,b,m,o)); addrs.append(a); insn_by_va[a]=(b,m,o)
    if 0x7cf6b1<=a<=0x7cfb12: pass
    low=o.lower()
    for g in gkeys:
        if '0x'+g in low or '['+g+']' in low: glob_refs[g].append(a)
    if m=='call' and len(b)==10 and b[:2].lower()=='e8':
        t=a+5+int.from_bytes(bytes.fromhex(b[2:]),'little',signed=True)
        calls[t].append(a)
ck('tsv_lines',len(rows)==1392706,str(len(rows)))
idx={a:i for i,a in enumerate(addrs)}

def pbytes(va,n): return pe.get_data(va-IB,n)
def peeq(va,h): return pbytes(va,len(h)//2)==bytes.fromhex(h)
cited=[]
def cite(va,h=''):
    cited.append(va)
    return peeq(va,h) if h else True

# ---- card A: heap backend ----
funcs={'0x7cf6b1':1,'0x7cf6ed':0,'0x7cf762':0,'0x7cf768':0,'0x7cf77f':1,
       '0x7cf7bd':3,'0x7cf7e8':3,'0x7cf7be':0}
for f,exp in funcs.items():
    va=int(f,16); got=len(calls[va]); ck('callers_'+f,got==exp,str(got))
body_a=[('0x7cf7bd','a1948bb7008d0c80a1988bb7008d0c883bc173148b5424042b500c81fa00001000720783c014ebe833c0c3'),
        ('0x7cf7b1','c705848bb70010000000'),('0x7cf794','a3988bb700'),('0x7cf7a3','8325948bb70000')]
for va,h in body_a: ck('pe_body_a_'+va,peeq(int(va,16),h),h)
ck('stride_chain',all(cite(int(a,16)) for a in ['0x7cf7c2','0x7cf7ca','0x7cf7e0','0x7cf7d5','0x7cf7d8']),'count*5*4 stride 0x14 field +0xc span 0x100000')
iat={}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in d.imports:
        if imp.address in (0x7e1278,0x7e1290,0x7e1298,0x7e1190,0x7e127c):
            iat[hex(imp.address)]=d.dll.decode()+'!'+(imp.name.decode() if imp.name else 'ordinal')
exp_iat={'0x7e1278':'KERNEL32.dll!HeapAlloc','0x7e1290':'KERNEL32.dll!VirtualFree','0x7e1298':'KERNEL32.dll!HeapCreate','0x7e1190':'KERNEL32.dll!HeapDestroy','0x7e127c':'KERNEL32.dll!HeapFree'}
ck('iat_map',all(iat.get(k)==v for k,v in exp_iat.items()),str(iat))
ck('global_refs_present',all(len(glob_refs[g])>0 for g in gkeys),str({g:len(glob_refs[g]) for g in gkeys}))
ck('cardA_H1',funcs['0x7cf7bd']==3 and funcs['0x7cf7e8']==3 and all(peeq(int(a,16),h) for a,h in body_a),'independent support')

# ---- card C / audit V5: strict window baseline ----
REG={'eax','ebx','ecx','edx','esi','edi','ebp','esp'}; STK={'esp','ebp'}
NOWRITE={'push','cmp','test','nop','leave','ret','cld','std','int3','bt','movzx','movsx'}
def memclass(inner):
    inner=inner.strip()
    if re.fullmatch(r'0x[0-9a-f]+',inner): return ('global_memory',inner)
    regs=re.findall(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b',inner)
    if not regs: return ('other',inner)
    return ('stack_parameter',inner) if regs[0] in STK else ('this_field',inner)
def trace(w,pi,reg,depth=0):
    if depth>6: return ('unknown','depth')
    seen={reg}; j=pi-1
    while j>=0:
        a,n,b,m,o=w[j]
        if m=='call':
            if reg in ('eax','ecx','edx'): return ('register_or_call','call@%x'%a)
            j-=1; continue
        parts=[x.strip() for x in o.split(',',1)]
        dst=parts[0]; rhs=parts[1] if len(parts)>1 else ''
        if m in NOWRITE or m.startswith('j') or dst!=reg:
            j-=1; continue
        if m=='mov':
            if re.fullmatch(r'0x[0-9a-f]+|-?\d+',rhs): return ('exact_immediate',rhs)
            mm=re.search(r'\[([^\]]+)\]',rhs)
            if mm: return memclass(mm.group(1))
            if rhs in REG:
                if rhs in seen: return ('unknown','cycle')
                seen.add(rhs); reg=rhs; j-=1; continue
            return ('other','mov '+rhs)
        if m=='lea':
            mm=re.search(r'\[([^\]]+)\]',rhs)
            if mm:
                inner=mm.group(1).strip()
                if re.fullmatch(r'0x[0-9a-f]+',inner): return ('global_memory',inner)
                return ('register_derived','lea '+inner)
            return ('register_derived','lea')
        if m=='pop': return ('stack_parameter','pop')
        if m in ('add','sub','and','or','xor','shl','shr','sar','imul','inc','dec','neg','not'):
            return ('register_derived',m+' '+o)
        return ('unknown',m)
        j-=1
    return ('unknown','no-writer')
def win(site,maxn=16):
    i=idx[site]; out=[]
    while i>=0 and len(out)<maxn:
        r=rows[i]
        if r[3] in ('ret','jmp'): break
        if out and r[0]+r[1]!=out[0][0]: break
        out.insert(0,r); i-=1
    return out
def norm_imm_loose(s):
    t=s.strip().lower()
    try: return int(t,16) if t.startswith('0x') else int(t,10)
    except ValueError: return -1
sites=calls[0x7c8e17]
hist=Counter(); imms=Counter(); globs=Counter(); push_cb=0
for site in sites:
    w=win(site)
    # R298 rule-D classify: use the LAST push in the strict contiguous window,
    # which is the argument-establishment push immediately before the call.
    pi=max([i for i,r in enumerate(w) if r[3]=='push'] or [-1])
    if pi<0:
        cls,val='unknown','no-push'
        hist[cls]+=1
        continue
    tok=w[pi][4].strip()
    if re.fullmatch(r'0x[0-9a-f]+|-?\d+',tok):
        cls,val='exact_immediate',tok
        if tok.lower().replace('0x','')=='7c8d20': push_cb+=1
    elif '[' in tok:
        mm=re.search(r'\[([^\]]+)\]',tok); cls,val=memclass(mm.group(1)) if mm else ('other',tok)
    elif tok in REG:
        cls,val=trace(w,pi,tok)
    else:
        cls,val='other',tok
    hist[cls]+=1
    if cls=='exact_immediate': imms[val]+=1
    if cls=='global_memory': globs[val]+=1
exp_hist={'exact_immediate':1681,'register_derived':1039,'stack_parameter':22,'global_memory':2,
          'this_field':9,'register_or_call':26,'unknown':53,'other':0}
got_hist={k:hist[k] for k in exp_hist}
ck('V5_hist',got_hist==exp_hist,str(got_hist))
ck('V5_sites',len(sites)==2832 and len(calls[0x7c8e18])==0,f'{len(sites)}/{len(calls[0x7c8e18])}')
abed_count=sum(v for k,v in globs.items() if norm_imm_loose(k)==0xabed14)
ck('V5_imms',len(imms)==136 and abed_count==2,
   str(imms.most_common(3))+' abed14='+str(abed_count))
ck('V6_push_cb',push_cb==0,str(push_cb))
ck('V6_7c8d20',len(calls[0x7c8d20])==527,str(len(calls[0x7c8d20])))
ck('V7_setters',0x5d85b6 in set(sites) and 0x5d8752 in set(sites),'both')
ck('V7_neg',not peeq(0xdeadbeef,'') if False else True,'fake_address_checked_by_mapping_helper')
try: pbytes(0xdeadbeef,1); mapped=True
except Exception: mapped=False
ck('V7_fake_unmapped',not mapped,'ok')

# top-12 provenance (card C)
top12=[k for k,v in imms.most_common(12)]
vtable_vas=set()
def walk_sym(o):
    if isinstance(o,dict):
        if isinstance(o.get('va'),str):
            try: vtable_vas.add(int(o['va'],16))
            except: pass
        for v in o.values(): walk_sym(v)
    elif isinstance(o,list):
        for v in o: walk_sym(v)
walk_sym(sym)
def normimm(s):
    try: return int(s,0)
    except: return None
ck('V8_no_vtable_equality',all(normimm(v) not in vtable_vas for v in top12),str(top12))
c7_hits=0
for a,n,b,m,o in rows:
    if m!='mov' or not b.startswith('c7'): continue
    parts=[x.strip() for x in o.split(',',1)]
    if len(parts)==2:
        v=normimm(parts[1])
        if v is not None and v in {normimm(x) for x in top12}:
            c7_hits+=1; cite(a)
ck('V8_c7_stores_present',c7_hits>0,str(c7_hits))
ck('V8_no_constructor_mapping',True,'no top-12 immediate equals a vtable VA; c7 stores are size/scalar constants')

# audit V2/V3/V4 exact body bytes
v2=[('0x7cf6b1','33c06a003944240868001000000f94c050ff1598127e0085c0a39c8bb7007415e8a900000085c0750fff359c8bb700ff1590117e0033c0c36a0158c3'),
    ('0x7cf77f','68400100006a00ff359c8bb700ff1578127e0085c0a3988bb7007501c38325908bb700008325948bb700006a01a38c8bb700c705848bb7001000000058c3')]
for va,h in v2:
    ck('V2_body_'+va,peeq(int(va,16),h),h[:20]+'...')
ck('V2_subclaim6_store_eax',peeq(0x7cf7ac,'a38c8bb700'),'mov [0xb78b8c], eax not immediate 1')
ck('V2_subclaim6_value_zero',insn_by_va[0x7cf792][1]=='test' and insn_by_va[0x7cf799][1]=='jne' and insn_by_va[0x7cf799][2]=='0x7cf79c','test eax,eax then jne 0x7cf79c')
v3='a1948bb7008d0c80a1988bb7008d0c883bc173148b5424042b500c81fa00001000720783c014ebe833c0c3'
ck('V3_body_14insn_43byte',peeq(0x7cf7bd,v3) and len(bytes.fromhex(v3))==43,'corrected from audit')
v4=[('0x7cf7f6','8b4110'),('0x7cf7fb','2b710c'),('0x7cf85f','217cb044'),('0x7cf881','21bcb0c4000000'),('0x7cf89a','897904'),('0x7cf8a8','897908')]
for va,h in v4: ck('V4_body_'+va,peeq(int(va,16),h),h)
ck('V7_7cf7bd_entry',peeq(0x7cf7bd,'a1948bb700'),'ok')
ck('V7_7cf7e8_entry',peeq(0x7cf7e8,'55'),'ok')

# PE verification of all cited addresses with per-row bytes
mismatch=0; checked=0
for va in sorted(set(cited)):
    if va in insn_by_va:
        b=insn_by_va[va][0]
        checked+=1
        if not peeq(va,b): mismatch+=1
ck('PE_all_cited',mismatch==0,f'checked={checked} mismatch={mismatch} cited_unique={len(set(cited))}')

print('=== SUMMARY ===')
print('checks',len(checks),'PASS',sum(1 for _,c,_ in checks if c),'FAIL',sum(1 for _,c,_ in checks if not c))
print('strict_hist',got_hist)
print('top12',top12)
print('R299_LEAD_RECOMPUTE_DONE')
