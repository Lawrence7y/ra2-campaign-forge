#!/usr/bin/env python3
import hashlib, re, struct, sys, os
BASE='/home/t628/projects/ra2-campaign-forge'
TSV=BASE+'/_r281_lead/insn.tsv'; PE=BASE+'/ra2bench/gamemd.exe'
OUT=BASE+'/_r296s/lead_recompute.txt'
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()
rows=[]
n=0
for ln in open(TSV,errors='replace'):
    n+=1
    p=ln.rstrip('\n').split('\t')
    if len(p)>=4:
        try: a=int(p[0],16)
        except ValueError: continue
        rows.append((a,p[1],p[2],p[3]))
import pefile
pe=pefile.PE(PE); ib=pe.OPTIONAL_HEADER.ImageBase
d=open(PE,'rb').read()
def rd(va,k):
    o=pe.get_offset_from_rva(va-ib)
    return d[o:o+k]
def vt(va,k=8):
    b=rd(va,4*k);return [hex(x) for x in struct.unpack('<%dI'%k,b)]
results=[]
def chk(name,ok,detail): results.append(('PASS' if ok else 'FAIL',name,detail))
tsh=sha(TSV);peh=sha(PE)
chk('S0 corpus',n==1392706 and tsh=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e' and peh=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476','rows=%d tsv=%s pe=%s'%(n,tsh[:12],peh[:12]))
byname={a:(by,mn,op) for a,by,mn,op in rows}
for va in (0x4115a9,0x4115d9,0x41165f):
    chk('S1 write %x'%va, va in byname and byname[va][0]=='c70698217e00' and '0x7e2198' in byname[va][2], str(byname.get(va)))
chk('S2 slot0',vt(0x7e2198,1)==['0x4115d0'],str(vt(0x7e2198,4)))
def body(va):
    idx=[i for i,r in enumerate(rows) if r[0]<=va]
    if not idx:return None
    i=idx[-1]
    # nearest preceding ret row at or before va is not right; find preceding ret then body to next ret
    prev=None
    for j in range(i,-1,-1):
        if rows[j][2]=='ret':prev=j;break
    nxt=None
    for j in range(i,len(rows)):
        if rows[j][2]=='ret':nxt=j;break
    return (rows[prev][0] if prev is not None else None, rows[nxt][0] if nxt is not None else None, (nxt-prev-1 if prev is not None and nxt is not None else None))
for va in (0x4115a0,0x4115d0,0x411650):
    b=body(va)
    inside=[r for r in rows if b and b[0]<r[0]<=b[1] and r[0]>=va-0x10]
    wt=[r for r in inside if r[0] in (0x4115a9,0x4115d9,0x41165f)]
    chk('S3 body %x'%va,b is not None and b[0] is not None and b[1] is not None and len(wt)>=1,'bounds=%s writes=%s'%(b,[hex(x[0]) for x in wt]))
three=[body(v) for v in (0x4115a0,0x4115d0,0x411650)]
chk('S4 distinct',len({(b[0],b[1]) for b in three})==3,str(three))
refs=[r for r in rows if re.search(r'0x7e2198\b',r[3],re.I)]
chk('S5 ten refs',len(refs)==10,'count=%d addrs=%s'%(len(refs),[hex(r[0]) for r in refs]))
esi=[r for r in refs if '[esi]' in r[3]]
chk('S6 esi census',len(esi)==5 and {0x4115a9,0x4115d9,0x41165f}.issubset({r[0] for r in esi}),str([hex(r[0]) for r in esi]))
g1=byname.get(0x753a3a);g2=byname.get(0x753aba)
chk('S7 globals',g1 is not None and g1[0]=='c70528d9b20098217e00' and g2 is not None and g2[0]=='c705f0d7b20098217e00' and '0xb2d928' in g1[2] and '0xb2d7f0' in g2[2],'g1=%s g2=%s'%(g1,g2))
a1=rd(0x7e2198,16);a2=rd(0x4115d0,16);a3=rd(0x4115a0,16);a4=rd(0x411650,16)
n1=rd(0x7e2199,16);n2=rd(0x4115d1,16)
chk('S8 PE anchors',a1[:4]==b'\xd0\x15\x41\x00' and len(a2)==16 and len(a3)==16 and len(a4)==16,'a1=%s a2=%s a3=%s a4=%s'%(a1.hex(),a2.hex(),a3.hex(),a4.hex()))
chk('S9 negctl',a1!=n1 and a2!=n2,'%s %s'%(n1.hex(),n2.hex()))
for status,name,detail in results:print(status,name,detail)
text='\n'.join('%s %s %s'%r for r in results)+'\n'
open(OUT,'w',newline='\n').write(text)
print('OUT',OUT,'sha256',hashlib.sha256(text.encode()).hexdigest(),'checks',len(results),'PASS',sum(1 for r in results if r[0]=='PASS'))
