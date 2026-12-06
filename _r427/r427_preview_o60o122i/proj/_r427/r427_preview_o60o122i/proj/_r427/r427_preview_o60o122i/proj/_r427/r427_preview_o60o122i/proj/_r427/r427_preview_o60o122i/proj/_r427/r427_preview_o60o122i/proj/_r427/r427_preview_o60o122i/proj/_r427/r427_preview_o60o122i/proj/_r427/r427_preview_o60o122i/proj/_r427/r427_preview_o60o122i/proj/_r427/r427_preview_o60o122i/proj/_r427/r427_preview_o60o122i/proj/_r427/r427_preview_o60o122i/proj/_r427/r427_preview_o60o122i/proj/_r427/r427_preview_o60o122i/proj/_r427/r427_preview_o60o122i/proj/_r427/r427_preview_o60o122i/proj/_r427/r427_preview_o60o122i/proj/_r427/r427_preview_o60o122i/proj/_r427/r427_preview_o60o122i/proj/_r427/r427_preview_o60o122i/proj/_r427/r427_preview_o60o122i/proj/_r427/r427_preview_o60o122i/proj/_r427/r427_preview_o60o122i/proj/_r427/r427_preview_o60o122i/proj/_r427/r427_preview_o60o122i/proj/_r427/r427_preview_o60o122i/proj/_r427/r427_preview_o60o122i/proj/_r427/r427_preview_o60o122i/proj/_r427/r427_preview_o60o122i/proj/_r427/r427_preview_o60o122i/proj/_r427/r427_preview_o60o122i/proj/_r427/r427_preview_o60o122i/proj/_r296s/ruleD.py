#!/usr/bin/env python3
import hashlib, re, struct, collections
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
        rows.append((a,p[1],p[2],p[3]))
import pefile
pe=pefile.PE(PE);ib=pe.OPTIONAL_HEADER.ImageBase;d=open(PE,'rb').read()
def rd(va,k):
    o=pe.get_offset_from_rva(va-ib);return d[o:o+k]
def vt(va,k):return [int.from_bytes(rd(va+4*i,4),'little') for i in range(k)]
byname={a:(by,mn,op) for a,by,mn,op in rows}
res=[]
def chk(name,ok,detail):res.append(('PASS' if ok else 'FAIL',name,detail))
tsh=sha(TSV);peh=sha(PE)
chk('D0 corpus',n==1392706 and tsh=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e' and peh=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476','rows=%d tsv=%s pe=%s'%(n,tsh[:12],peh[:12]))
for va in (0x4115a9,0x4115d9,0x41165f):
    chk('D1 TSV write %x'%va,va in byname and byname[va][0]=='c70698217e00' and byname[va][2]=='dword ptr [esi], 0x7e2198',str(byname.get(va)))
chk('D2 PE slot0',vt(0x7e2198,8)==[0x4115d0]+[0x4c9150]*7,str([hex(x) for x in vt(0x7e2198,8)]))
def findret(start,step,addr):
    i=start
    while 0<=i<len(rows):
        if rows[i][2]=='ret':return i
        i+=step
    return None
def body(va):
    idx=[i for i,r in enumerate(rows) if r[0]<=va]
    if not idx:return None
    p=findret(idx[-1],-1,va);q=findret(idx[-1],1,va)
    if p is None or q is None:return None
    return (p,q,rows[p][0],rows[q][0],rows[p][1],rows[q][1],q-p-1)
B={v:body(v) for v in (0x4115a0,0x4115d0,0x411650)}
expect={0x4115a0:(0x411592,0x4115bd,'c3','c20400',24),0x4115d0:(0x4115c2,0x4115ed,'c3','c20400',24),0x411650:(0x41164d,0x411675,'c3','c20400',15)}
for v,e in expect.items():
    b=B[v]
    _det=repr(b)
    chk('D3 body %x'%v,b is not None and (b[2],b[3],b[4],b[5],b[7])==e,_det)
pairs={(b[2],b[3]) for b in B.values() if b}
chk('D4 three distinct bodies',len(pairs)==3,str(sorted((hex(x),hex(y)) for x,y in pairs)))
refs=[r for r in rows if re.search(r'0x7e2198\b',r[3],re.I)]
chk('D5 ten 0x7e2198 writers',len(refs)==10,'addrs=%s'%[hex(r[0]) for r in refs])
esi=[r[0] for r in refs if r[3]=='dword ptr [esi], 0x7e2198']
chk('D6 five esi writers',esi==[0x4115a9,0x4115d9,0x41165f,0x4ba709,0x4c1b2b],'esi=%s'%[hex(x) for x in esi])
# card B group-level claims
groups={(0x4aec70,'c70098217e00','dword ptr [eax], 0x7e2198',14),(0x4ba709,'c70698217e00','dword ptr [esi], 0x7e2198',52),(0x4c1b2b,'c70698217e00','dword ptr [esi], 0x7e2198',55)}
for va,by,op,cnt in groups:
    b=body(va)
    chk('D7 group %x'%va,va in byname and byname[va][0]==by and byname[va][2]==op and b is not None and b[7]==cnt,'bytes=%s rows=%s'%(byname.get(va,('?',)),b[7] if b else None))
for va in (0x5ff593,0x5ff715):
    b=body(va)
    chk('D8 shared stack %x'%va,va in byname and byname[va][0]=='c744244498217e00' and byname[va][2]=='dword ptr [esp + 0x44], 0x7e2198' and b is not None and b[7]==290 and (b[2],b[3])==(0x5ff413,0x5ff7f6),'body=%s'%(b,))
for va,by,op,ret in ((0x753a3a,'c70528d9b20098217e00','dword ptr [0xb2d928], 0x7e2198',(0x753a26,0x753a44)),(0x753aba,'c705f0d7b20098217e00','dword ptr [0xb2d7f0], 0x7e2198',(0x753aa6,0x753ac4))):
    b=body(va)
    chk('D9 global %x'%va,va in byname and byname[va][0]==by and byname[va][2]==op and b is not None and b[7]==12 and (b[2],b[3])==ret,'body=%s'%(b,))
# all ten reference counts zero
refcnt=collections.Counter()
for r in rows:
    for va in [x[0] for x in refs]:
        if re.search(r'0x%x\b'%va,r[3],re.I):refcnt[(va,r[2])]+=1
chk('D10 zero ref to writers',all(v==0 for v in refcnt.values()),'nonzero=%s'%{k:v for k,v in refcnt.items() if v})
# PE anchors and negative controls
anc={0x7e2198:'d015410050914c0050914c0050914c00',0x4115d0:'8a442404568bf1a801c70698217e0074',0x4115a0:'8a442404568bf1a801c70698217e0074',0x411650:'568bf18d4e14e8f59702008a442408c7',0x753a3a:'c70528d9b20098217e00c39090909090',0x753aba:'c705f0d7b20098217e00c39090909090'}
for va,exp in anc.items():chk('D11 PE anchor %x'%va,rd(va,16).hex()==exp,rd(va,16).hex())
for va in anc:chk('D12 negctl +1 %x'%va,rd(va,16)!=rd(va+1,16),'aligned=%s plus1=%s'%(rd(va,16).hex(),rd(va+1,16).hex()))
chk('D13 BSS tail unavailable',pe.get_offset_from_rva(0xb2d928-ib)>=0x412000+0x6c000 and pe.get_offset_from_rva(0xb2d7f0-ib)>=0x412000+0x6c000,'both globals past .data raw_size')
# delivered artifacts hashes
arts={'_r296s/cardA/evidence.py':'bf89bb0f7fb5e6da687183ce6f9ca7e8445caccf7048f14d9cafb5debf845085','_r296s/cardA/result.txt':'c3ccd8526c2a30e3604fcca14d4cd727e21aab47c0e9e7e89191221a04dffcce','_r296s/cardB/evidence.py':'47457d54525f0dcda9199a5961a50944f12eff2a36f166c4ef65090340fcb0aa','_r296s/cardB/result.txt':'732b82a64a80254b6c4fa7ebcf99526c66a568ff45ace1ba8d17e9982eb0a5de','_r296s/audit/audit_out.txt':'4b5de6d7a9980eca135ed19d39a63e04ce39dc3ba4ae2ee00ffe57dc7c9fea00'}
for p,e in arts.items():chk('D14 artifact %s'%p,sha(BASE+'/'+p)==e,sha(BASE+'/'+p))
text='\n'.join('%s %s %s'%r for r in res)+'\n'
open(OUT,'w',newline='\n').write(text)
print(text,end='')
print('OUT',OUT,'sha256',hashlib.sha256(text.encode()).hexdigest(),'checks',len(res),'PASS',sum(1 for r in res if r[0]=='PASS'))
