#!/usr/bin/env python3
import hashlib, re, struct
BASE='/home/t628/projects/ra2-campaign-forge'
TSV=BASE+'/_r281_lead/insn.tsv'; PE=BASE+'/ra2bench/gamemd.exe'
OUT=BASE+'/_r296s/ruleD_result.txt'
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''):h.update(b)
    return h.hexdigest()
rows=[];n=0
for ln in open(TSV,errors='replace'):
    n+=1;p=ln.rstrip('\n').split('\t')
    if len(p)>=4:
        try:a=int(p[0],16)
        except ValueError:continue
        rows.append({'a':a,'b':p[1],'m':p[2],'o':p[3]})
import pefile
pe=pefile.PE(PE);ib=pe.OPTIONAL_HEADER.ImageBase;d=open(PE,'rb').read()
def rd(va,k):
    return d[pe.get_offset_from_rva(va-ib):pe.get_offset_from_rva(va-ib)+k]
R=[]
def C(name,ok,detail=''):R.append(('PASS' if ok else 'FAIL',name,detail))
tsh=sha(TSV);peh=sha(PE)
C('D0-corpus',n==1392706 and tsh=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e' and peh=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476','rows=%d tsv=%s pe=%s'%(n,tsh[:12],peh[:12]))
by={r['a']:r for r in rows}
for va in (0x4115a9,0x4115d9,0x41165f):
    r=by.get(va,{});C('D1-write-%x'%va,r.get('b')=='c70698217e00' and r.get('o')=='dword ptr [esi], 0x7e2198',str(r))
slots=[int.from_bytes(rd(0x7e2198+4*i,4),'little') for i in range(8)]
C('D2-slot0',slots==[0x4115d0]+[0x4c9150]*7,[hex(x) for x in slots])
def body(va):
    idx=max(i for i,r in enumerate(rows) if r['a']<=va)
    p=None;q=None
    for i in range(idx,-1,-1):
        if rows[i]['m']=='ret':p=i;break
    for i in range(idx,len(rows)):
        if rows[i]['m']=='ret':q=i;break
    if p is None or q is None:return None
    return (rows[p]['a'],rows[q]['a'],rows[p]['b'],rows[q]['b'],q-p-1)
exp={0x4115a0:(0x411592,0x4115bd,'c3','c20400',24),0x4115d0:(0x4115c2,0x4115ed,'c3','c20400',24),0x411650:(0x41164d,0x411675,'c3','c20400',15)}
for va,e in exp.items():
    b=body(va);C('D3-body-%x'%va,b==e,'got=%s want=%s'%(b,e))
C('D4-distinct',len({(body(v)[0],body(v)[1]) for v in exp})==3,'three ret pairs disjoint')
refs=[r for r in rows if re.search(r'0x7e2198\b',r['o'],re.I)]
C('D5-ten-writers',len(refs)==10,[hex(r['a']) for r in refs])
esi=[r['a'] for r in refs if r['o']=='dword ptr [esi], 0x7e2198']
C('D6-five-esi',esi==[0x4115a9,0x4115d9,0x41165f,0x4ba709,0x4c1b2b],[hex(x) for x in esi])
groups=[(0x4aec70,'c70098217e00','dword ptr [eax], 0x7e2198',14),(0x4ba709,'c70698217e00','dword ptr [esi], 0x7e2198',52),(0x4c1b2b,'c70698217e00','dword ptr [esi], 0x7e2198',55)]
for va,bb,oo,cnt in groups:
    r=by.get(va,{});b=body(va)
    C('D7-group-%x'%va,r.get('b')==bb and r.get('o')==oo and b is not None and b[4]==cnt,'row=%s body=%s'%(r,b))
for va in (0x5ff593,0x5ff715):
    r=by.get(va,{});b=body(va)
    C('D8-stack-%x'%va,r.get('b')=='c744244498217e00' and r.get('o')=='dword ptr [esp + 0x44], 0x7e2198' and b is not None and b[4]==290 and b[0]==0x5ff413 and b[1]==0x5ff7f6,'row=%s body=%s'%(r,b))
for va,bb,oo,pair in ((0x753a3a,'c70528d9b20098217e00','dword ptr [0xb2d928], 0x7e2198',(0x753a26,0x753a44)),(0x753aba,'c705f0d7b20098217e00','dword ptr [0xb2d7f0], 0x7e2198',(0x753aa6,0x753ac4))):
    r=by.get(va,{});b=body(va)
    C('D9-global-%x'%va,r.get('b')==bb and r.get('o')==oo and b is not None and b[4]==12 and (b[0],b[1])==pair,'row=%s body=%s'%(r,b))
addrs=[r['a'] for r in refs]
nrefs=sum(1 for r in rows if any(re.search(r'0x%x\b'%a,r['o'],re.I) for a in addrs))
C('D10-no-ref-to-writers',nrefs==0,'refs=%d'%nrefs)
anc={0x7e2198:'d015410050914c0050914c0050914c00',0x4115d0:'8a442404568bf1a801c70698217e0074',0x4115a0:'8a442404568bf1a801c70698217e0074',0x411650:'568bf18d4e14e8f59702008a442408c7',0x753a3a:'c70528d9b20098217e00c39090909090',0x753aba:'c705f0d7b20098217e00c39090909090'}
for va,e in anc.items():
    a=rd(va,16).hex();b=rd(va+1,16).hex()
    C('D13-anchor-%x'%va,a==e and a!=b,'aligned=%s plus1=%s'%(a,b))
C('D14-bss-tail',all(pe.get_offset_from_rva(x-ib)>=0x412000+0x6c000 for x in (0xb2d928,0xb2d7f0)),'both globals past raw_size')
arts={'_r296s/cardA/evidence.py':'bf89bb0f7fb5e6da687183ce6f9ca7e8445caccf7048f14d9cafb5debf845085','_r296s/cardA/result.txt':'c3ccd8526c2a30e3604fcca14d4cd727e21eab47c0e9e7e89191221a04dffcce','_r296s/cardB/evidence.py':'47457d54525f0dcda9199a5961a50944f12eff2a36f166c4ef65090340fcb0aa','_r296s/cardB/result.txt':'732b82a64a80254b6c4fa7ebcf99526c66a568ff45ace1ba8d17e9982eb0a5de','_r296s/audit/audit_out.txt':'4b5de6d7a9980eca135ed19d39a63e04ce39dc3ba4ae2ee00ffe57dc7c9fea00'}
for p,e in arts.items():
    v=sha(BASE+'/'+p);C('D15-hash-%s'%p,v==e,v)
text='\n'.join('%s %s %s'%r for r in R)+'\n'
open(OUT,'w',newline='\n').write(text)
print(text,end='')
print('OUT',OUT,'sha256',hashlib.sha256(text.encode()).hexdigest(),'checks',len(R),'PASS',sum(1 for r in R if r[0]=='PASS'))
