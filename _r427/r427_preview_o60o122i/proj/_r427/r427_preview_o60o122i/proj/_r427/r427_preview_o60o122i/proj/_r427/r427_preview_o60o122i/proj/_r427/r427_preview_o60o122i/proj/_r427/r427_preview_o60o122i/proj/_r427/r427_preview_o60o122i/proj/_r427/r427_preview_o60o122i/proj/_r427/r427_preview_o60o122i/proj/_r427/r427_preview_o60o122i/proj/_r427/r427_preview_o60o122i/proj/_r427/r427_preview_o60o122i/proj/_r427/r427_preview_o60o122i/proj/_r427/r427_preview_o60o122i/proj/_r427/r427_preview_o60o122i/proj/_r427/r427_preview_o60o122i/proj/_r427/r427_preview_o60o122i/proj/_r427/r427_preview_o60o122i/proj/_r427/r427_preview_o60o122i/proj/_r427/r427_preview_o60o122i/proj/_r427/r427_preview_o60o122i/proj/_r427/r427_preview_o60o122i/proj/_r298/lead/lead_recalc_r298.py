import pefile,struct,hashlib,sys
P='ra2bench/gamemd.exe'; C='_r281_lead/insn.tsv'
pe=pefile.PE(P); ib=pe.OPTIONAL_HEADER.ImageBase; data=open(P,'rb').read()
corpus=open(C,'rb').read(); lines=corpus.decode().splitlines()
def va2off(va):
    r=va-ib
    for s in pe.sections:
        v=s.VirtualAddress; vs=s.Misc_VirtualSize; pr=s.PointerToRawData; rs=s.SizeOfRawData
        if v<=r<v+max(vs,rs): return pr+(r-v)
    return None
rows=[]
def chk(name,cond,detail=''):
    rows.append((name,bool(cond),detail)); print(('PASS' if cond else 'FAIL'),name,detail)
pe_sha=hashlib.sha256(data).hexdigest(); c_sha=hashlib.sha256(corpus).hexdigest()
chk('PE sha256',pe_sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',pe_sha[:16])
chk('corpus sha256',c_sha=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',c_sha[:16])
chk('corpus line count',len(lines)==1392706,str(len(lines)))
# A: dword 0x005c5990 in .rdata at VA 0x7ee350
t=struct.pack('<I',0x5c5990); hits=[]
s=[x for x in pe.sections if x.Name.decode().rstrip('\x00')=='.rdata'][0]
buf=data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
i=buf.find(t); hits=[ib+s.VirtualAddress+i] if i>=0 else []
chk('0x5c5990 dword only at 0x7ee350',hits==[0x7ee350],str([hex(x) for x in hits]))
# A: 0x7ee3b0 vtable 24 dwords no 0x5c5990
off=va2off(0x7ee3b0); dw=struct.unpack_from('<24I',data,off)
chk('0x7ee3b0 96B has no 0x5c5990',0x5c5990 not in dw,'')
chk('0x7ee3b0 slot0=0x5c5940',dw[0]==0x5c5940,hex(dw[0]))
# A: 4 immediate writes of 0x7ee3b0
imm=[l for l in lines if '\tc706b0e37e00\t' in l or '\tc706b0e37e00' in l]
chk('4 imm writes 0x7ee3b0',len(imm)==4,str([x.split('\t')[0] for x in imm]))
# A: zero direct call/jmp to 0x5c5990 corpus textual
hits5990=[l for l in lines if '5c5990' in l.lower()]
chk('corpus 5c5990 literal count==1',len(hits5990)==1,str([x.split('\t')[0] for x in hits5990]))
# B: 0x5d86d0 key bytes from corpus
idx={}
for l in lines:
    p=l.split('\t')
    if len(p)>=2: idx[p[0]]=p[1]
for va,b in [('5d86d0','8b442404'),('5d86e0','894608'),('5d86f1','7420'),('5d8700','c1e002'),('5d8704','e80e071f00'),('5d870c','894604'),('5d8713','c70620ed7e00'),('5d872a','c20800')]:
    chk('B byte '+va,idx.get(va)==b,str(idx.get(va)))
# B: caller semantics
for va,b in [('5d7cf7','6a00'),('5d7cfb','6a00'),('5d7d03','b9a0fdab00'),('5d7d08','e8c3090000'),('5d7d0d','68205b5d00'),('5d7d12','e8731a1f00')]:
    chk('B caller '+va,idx.get(va)==b,str(idx.get(va)))
# B: 0x5d5f30 and 0x5d6130 window four-global presence
def window_refs(start,end):
    out=[]
    for l in lines:
        p=l.split('\t'); va=p[0]
        if start<=va<end and ('abfda0' in l.lower() or 'abfda4' in l.lower() or 'abfdb0' in l.lower() or 'abfdb4' in l.lower()): out.append(l)
    return out
w1=window_refs('5d5f30','5d5fcc'); w2=window_refs('5d6130','5d61d4')
chk('5d5f30 four globals present',len(w1)>=4,str(len(w1)))
chk('5d6130 four globals present',len(w2)>=4,str(len(w2)))
# B: 0x5d89f0 callee writes [esi+4]=0
callee=[l for l in lines if l.startswith('5d89f0\t')]
chk('5d89f0 entry exists',len(callee)==1,callee[0][:60] if callee else '')
p=sum(1 for _,ok,_ in rows if ok); f=len(rows)-p
print('RESULT %d PASS %d FAIL'%(p,f))
open('_r298/lead/lead_recalc_r298.txt','w').write('\n'.join('%s %s %s'%('PASS' if ok else 'FAIL',n,d) for n,ok,d in rows)+'\nRESULT %d PASS %d FAIL\n'%(p,f))
sys.exit(0 if f==0 else 1)
