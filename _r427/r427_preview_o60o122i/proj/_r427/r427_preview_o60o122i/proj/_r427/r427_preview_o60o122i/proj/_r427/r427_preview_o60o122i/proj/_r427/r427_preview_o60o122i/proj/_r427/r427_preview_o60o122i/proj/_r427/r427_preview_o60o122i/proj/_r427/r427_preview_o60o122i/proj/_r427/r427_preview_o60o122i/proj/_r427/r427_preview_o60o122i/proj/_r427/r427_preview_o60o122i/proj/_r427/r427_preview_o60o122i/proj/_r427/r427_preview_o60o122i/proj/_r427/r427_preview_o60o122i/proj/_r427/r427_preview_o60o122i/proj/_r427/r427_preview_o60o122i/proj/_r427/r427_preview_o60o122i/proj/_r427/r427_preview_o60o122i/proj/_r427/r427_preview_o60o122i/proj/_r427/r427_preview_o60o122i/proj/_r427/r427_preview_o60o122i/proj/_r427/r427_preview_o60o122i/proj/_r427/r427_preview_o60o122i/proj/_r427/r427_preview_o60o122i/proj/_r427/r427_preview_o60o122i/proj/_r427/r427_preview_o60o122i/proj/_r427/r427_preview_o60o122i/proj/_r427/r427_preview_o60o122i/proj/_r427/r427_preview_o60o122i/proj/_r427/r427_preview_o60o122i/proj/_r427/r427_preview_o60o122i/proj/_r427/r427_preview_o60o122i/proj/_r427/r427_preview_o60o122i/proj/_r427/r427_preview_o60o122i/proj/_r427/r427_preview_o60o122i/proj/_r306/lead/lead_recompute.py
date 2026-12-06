#!/usr/bin/env python3
# R306 lead independent one-pass recompute for card A and B targets.
import hashlib, os, pefile, re
TSV='_r281_lead/insn.tsv'; PE='ra2bench/gamemd.exe'
TARGETS={0x87c584:8897924,0xb78b8c:12028812,0xb78b90:12028816}
FAKES={0x87c585:8897925,0xb78b8d:12028813,0xb78b91:12028817}
NUM=re.compile(r'0x[0-9a-fA-F]+|\b\d+\b')
def vals(s):
    out=set()
    for t in NUM.findall(s):
        try: out.add(int(t,16) if t.lower().startswith('0x') else int(t,10))
        except: pass
    return out
def tok(s,v,d): return v in vals(s) or d in vals(s)
hts=hashlib.sha256(); hpe=hashlib.sha256(); rows=0
hits={k:[] for k in TARGETS}; fakes={k:0 for k in FAKES}; calls={0x7cf762:[],0x7cf768:[]}
with open(TSV,'rb') as f:
    for line in f:
        rows+=1; hts.update(line)
        p=line.rstrip(b'\r\n').decode('latin-1').split('\t')
        if len(p)<4: continue
        a=int(p[0],16); m=p[2]; o=p[3]
        for v,d in TARGETS.items():
            if tok(o,v,d): hits[v].append((a,p[1],m,o))
        for v,d in FAKES.items():
            if tok(o,v,d): fakes[v]+=1
        if m=='call' and re.fullmatch(r'0x[0-9a-fA-F]+',o.strip()):
            t=int(o.strip(),16)
            if t in calls: calls[t].append((a,p[1],m,o))
hpe.update(open(PE,'rb').read())
pe=pefile.PE(PE); img=pe.get_memory_mapped_image(); ib=pe.OPTIONAL_HEADER.ImageBase
anchors={0x7cf762:'a184c58700',0x7cf768:'8b442404',0x7cf778:'a384c58700',0x7cfb03:'a3908bb700',0x7cfb63:'a18c8bb700',0x7cfdf5:'3b1d908bb700'}
res=[]
def ck(tag,cond,detail=''):
    res.append((tag,'PASS' if cond else 'FAIL',detail))
ck('TSV_SHA',hts.hexdigest()=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',hts.hexdigest())
ck('PE_SHA',hpe.hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',hpe.hexdigest())
ck('TSV_ROWS',rows==1392706,str(rows))
for a,exp in anchors.items():
    got=img[a-ib:a-ib+len(exp)//2].hex()
    ck('BYTE_'+hex(a),got==exp,got)
for a,n in fakes.items(): ck('FAKE_'+hex(a),n==0,str(n))
for t in (0x7cf762,0x7cf768): ck('CALLS_'+hex(t),len(calls[t])==0,str(calls[t]))
print('hits:')
for v in hits:
    print(hex(v),len(hits[v]))
    for h in hits[v]: print(' ',hex(h[0]),*h[1:])
print('calls:',{hex(k):len(v) for k,v in calls.items()})
print('checks:',len(res),'PASS',sum(1 for _,s,_ in res if s=='PASS'))
for x in res: print(*x)
with open('_r306/lead/lead_recompute.txt','w') as f:
    f.write('\n'.join(f'{t}\t{s}\t{d}' for t,s,d in res)+'\n')
