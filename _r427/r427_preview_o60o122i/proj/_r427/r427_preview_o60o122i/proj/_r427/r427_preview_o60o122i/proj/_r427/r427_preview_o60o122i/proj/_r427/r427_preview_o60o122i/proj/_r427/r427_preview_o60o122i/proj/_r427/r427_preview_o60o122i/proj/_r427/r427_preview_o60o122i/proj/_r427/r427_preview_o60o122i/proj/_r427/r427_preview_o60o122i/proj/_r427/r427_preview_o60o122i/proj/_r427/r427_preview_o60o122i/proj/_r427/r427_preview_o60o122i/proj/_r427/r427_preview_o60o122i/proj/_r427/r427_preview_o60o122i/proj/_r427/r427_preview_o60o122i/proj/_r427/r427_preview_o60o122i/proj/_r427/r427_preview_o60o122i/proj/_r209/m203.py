# -*- coding: utf-8 -*-
"""R209-s17 m203（本段主结论，定稿）：单单一个函数 0x6bb9a0 = 77 个 TClassFactory 的 COM 注册器"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;r2o=P.r2o;dw=P.dw
pe=struct.unpack_from('<I',RAW,0x3c)[0]; IB=struct.unpack_from('<I',RAW,pe+24+28)[0]
imp_rva,_=struct.unpack_from('<II',RAW,pe+24+96+8)
o=r2o(IB+imp_rva); names={}; k=0
while True:
    oft,ts,fc,nm_rva,ft=struct.unpack_from('<IIIII',RAW,o+20*k)
    if nm_rva==0: break
    dll=P.cstr(IB+nm_rva,64).decode('latin1'); t=oft or ft; j=0
    while True:
        v=struct.unpack_from('<I',RAW,r2o(IB+t+4*j))[0]
        if v==0: break
        if not (v&0x80000000):
            fn=P.cstr(IB+v+2,80).decode('latin1'); names[IB+ft+4*j]=(dll,fn)
        j+=1
    k+=1
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
MD=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
tb=RAW[r2o(TLO):r2o(THI)]
pat=b'\x8b\xc1\xc7\x40\x04\x00\x00\x00\x00\xc7\x00'
ctors=[];j=tb.find(pat)
while j>=0:
    va=TLO+j; vt=struct.unpack_from('<I',tb,j+11)[0]
    if tb[j+15]==0xc3: ctors.append((va,vt))
    j=tb.find(pat,j+1)
fam=[c for c in ctors if 0x7f3768<=c[1]<=0x7f3e88]
fams=set(c[0] for c in fam)
start=0x6bb9a0
body=list(MD.disasm(RAW[r2o(start):r2o(start)+0x2400],start))
# 体终点：连续 >=16 个 0x90
end=None; idx=0
n=len(body)
while idx<n:
    if body[idx].bytes==b'\x90':
        k2=idx
        while k2<n and body[k2].bytes==b'\x90': k2+=1
        if k2-idx>=8 and body[idx].address>start+0x1000: end=body[idx].address; break
        idx=k2
    else: idx+=1
print('函数 0x%08x..%s 体长=%s 条数(至填充前)=%d'%(start,hex(end) if end else '?',
      (end-start) if end else '?', sum(1 for i in body if end is None or i.address<end)))
ct=[i for i in body if i.mnemonic=='call' and i.op_str.startswith('0x') and int(i.op_str,16) in fams]
print('族构造桩 E8 站点=%d 首=%08x 末=%08x 间距=%s'%(len(ct),ct[0].address,ct[-1].address,
      sorted(set(ct[i+1].address-ct[i].address for i in range(len(ct)-1)))))
def iatslot(i):
    if not i.op_str.startswith('dword ptr ['): return None
    s=i.op_str[11:].split(']')[0]
    try: return int(s,16)
    except: return None
cro=[(i.address,iatslot(i)) for i in body if i.mnemonic=='call' and iatslot(i)]
from collections import Counter
c1=Counter(names.get(s,('?','?'))[1] for a,s in cro)
print('体内 IAT 调用:',dict(c1))
reg=[(a,s) for a,s in cro if names.get(s,('',''))[1]=='CoRegisterClassObject']
print('CoRegisterClassObject 站点=%d 槽=%s'%(len(reg),sorted(set(s for a,s in reg))))
# 每段：new + ctor + CLSID 串 + CoRegister
segs=[]
for n2,c in enumerate(ct):
    a=c.address
    win=[i for i in body if a-0x30<=i.address<=a+0x70]
    news=[i for i in win if i.mnemonic=='call' and i.op_str=='0x7c8e17']
    pushes=[(i.address,int(i.op_str,16)) for i in win if i.mnemonic=='push' and i.op_str.startswith('0x')]
    regs=[i.address for i in win if iatslot(i) in set(s for _,s in reg)]
    segs.append((a,news[0].address if news else None,pushes,regs))
print('\n=== 前 3 段 ===')
for a,nw,ps,rg in segs[:3]:
    print('  ctor@%08x new@%s push_imm=%s CoRegister=%s'%(a,hex(nw) if nw else None,
          [(hex(x),hex(v)) for x,v in ps],[hex(x) for x in rg]))
nnew=sum(1 for a,nw,ps,rg in segs if nw)
nreg=sum(1 for a,nw,ps,rg in segs if rg)
nclsid=sum(1 for a,nw,ps,rg in segs if any(P.where(v)=='.rdata' for x,v in ps))
print('\n段总数=%d 含 operator new=%d 含 CoRegisterClassObject=%d 含 .rdata 立即数 push=%d'%(len(segs),nnew,nreg,nclsid))
print('\n=== 0x7c8e17 (operator new ?) ===')
for i in MD.disasm(RAW[r2o(0x7c8e17):r2o(0x7c8e17)+0x50],0x7c8e17):
    print('   %08x %-18s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print('\n=== 0x6c6400 ===')
for i in MD.disasm(RAW[r2o(0x6c6400):r2o(0x6c6400)+0x60],0x6c6400):
    print('   %08x %-18s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
json.dump({'start':hex(start),'end':hex(end) if end else None,'n_ctor':len(ct),
 'spacing':sorted(set(ct[i+1].address-ct[i].address for i in range(len(ct)-1))),
 'cro':len(reg),'seg_new':nnew,'seg_reg':nreg,'seg_clsid':nclsid},
 open('m203.json','w'),indent=1)
