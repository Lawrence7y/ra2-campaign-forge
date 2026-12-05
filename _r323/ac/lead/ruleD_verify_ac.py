#!/usr/bin/env python3
import os,re,struct,hashlib,json
ROOT="/home/t628/projects/ra2-campaign-forge"
TSV=ROOT+"/_r281_lead/insn.tsv"; PE=ROOT+"/ra2bench/gamemd.exe"; SYM=ROOT+"/out/reverse/symbols.json"
R=[]
def ck(n,c,d=""):
    R.append((n,bool(c),d)); print(("PASS" if c else "FAIL"),n,d)
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()
# strict body ranges from cards: first ret boundary
STARTS=[0x7d482c,0x7d4975,0x7d58f0]
cols={hex(k):[] for k in STARTS}; n=0; neg={0x7d482d:0,0x7d58f1:0}
state={k:{'start':False,'boundary':False} for k in STARTS}
with open(TSV,encoding='utf-8',errors='replace') as f:
    for line in f:
        n+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        ad=int(p[0],16); mn=p[2].strip(); op='\t'.join(p[3:])
        for k in STARTS:
            st=state[k]
            if not st['start']:
                if ad==k: st['start']=True; cols[hex(k)].append((ad,p[1].lower(),mn.lower(),op))
                continue
            if not st['boundary']:
                cols[hex(k)].append((ad,p[1].lower(),mn.lower(),op))
                if mn=='ret': st['boundary']=True
        if ad in neg: neg[ad]+=1
print('rows',n,'body sizes',{k:len(v) for k,v in cols.items()},'neg',neg)
ck('rows',n==1392706,str(n))
ck('cardA_body_sizes',[len(cols[k]) for k in ('0x7d482c','0x7d4975','0x7d58f0')]==[105,57,102],str([len(cols[k]) for k in ('0x7d482c','0x7d4975','0x7d58f0')]))
ck('neg_7d482d_present',neg[0x7d482d]==1,str(neg[0x7d482d]))
ck('neg_7d58f1_present',neg[0x7d58f1]==1,str(neg[0x7d58f1]))
# vptr writes in strict bodies: mov [base],imm where imm in 0x400000..0x900000 (hex without 0x in operand? corpus uses 0x)
vpat=re.compile(r'^dword ptr \[[^\]]+\], 0x([0-9a-fA-F]{6,8})$')
for k,v in cols.items():
    vw=[r for r in v if r[2]=='mov' and vpat.match(r[3]) and 0x400000<=int(vpat.match(r[3]).group(1),16)<=0x900000]
    print(k,'vptr_writes',len(vw),[(hex(r[0]),r[3]) for r in vw])
    ck('vptr_write_zero_%s'%k,len(vw)==0)
# global refs exact in windows
G=[0x87cb98,0x87cb9c,0x87cba0,0x87cba4]
gh=[]
for k,v in cols.items():
    for r in v:
        for g in G:
            if re.search(r'(?<![0-9a-fA-F])0x%x(?![0-9a-fA-F])'%g,r[3],re.I): gh.append((k,hex(r[0]),g,r[3]))
print('strict_global_refs',len(gh),gh)
ck('strict_global_refs_7',len(gh)==7,str(len(gh)))
# card B exact rows
want={0x66d547:'8bf1',0x66fe06:'8b8eec130000',0x66fe0c:'8b96e8130000',0x66fe26:'dd9ee8130000'}
rows={}
with open(TSV,encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.split('\t',3)
        if len(p)<4: continue
        ad=int(p[0],16)
        if ad in want: rows[ad]=(p[1].strip(),p[2].strip(),p[3].strip())
print('cardB_rows',{hex(k):v for k,v in rows.items()})
ck('cardB_exact_rows',all(k in rows and rows[k][0]==v for k,v in want.items()))
ck('cardB_tail_ops',rows.get(0x66fe06,('','',''))[2]=='ecx, dword ptr [esi + 0x13ec]' and rows.get(0x66fe0c,('','',''))[2]=='edx, dword ptr [esi + 0x13e8]')
# PE global dwords
peb=open(PE,'rb').read(); o=0x47cb90
dws=[struct.unpack_from('<I',peb,o+4*i)[0] for i in range(6)]
print('PE dwords 0x47cb90:',[hex(x) for x in dws])
ck('PE_dwords_cardA',dws==[8,0,3,7,0x78,0xa],str([hex(x) for x in dws]))
ck('pe_sha',sha(PE)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('sym_sha',sha(SYM)=='4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688')
# output file hygiene
for d in ('cardA','cardB'):
    base=ROOT+"/_r323/ac/"+d
    for fn in ('evidence.py','result.txt','SUMMARY_A.md' if d=='cardA' else 'SUMMARY_B.md'):
        q=base+'/'+fn
        if not os.path.exists(q): ck('file_%s_%s'%(d,fn),False,'missing'); continue
        b=open(q,'rb').read()
        ck('hygiene_%s_%s'%(d,fn),b'\r' not in b and b'`' not in b,'bytes=%d cr=%d bt=%d'%(len(b),b.count(b'\r'),b.count(b'`')))
p=sum(1 for _,ok,_ in R if ok); print('TOTAL',len(R),'PASS',p,'FAIL',len(R)-p)
