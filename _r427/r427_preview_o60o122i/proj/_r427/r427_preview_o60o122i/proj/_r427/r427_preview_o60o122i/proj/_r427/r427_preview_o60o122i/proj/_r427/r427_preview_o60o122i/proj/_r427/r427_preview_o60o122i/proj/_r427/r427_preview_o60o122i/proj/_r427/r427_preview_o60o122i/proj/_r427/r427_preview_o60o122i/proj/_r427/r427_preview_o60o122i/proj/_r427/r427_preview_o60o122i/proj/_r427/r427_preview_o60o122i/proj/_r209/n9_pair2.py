# -*- coding: utf-8 -*-
"""R209 修正版配对（窗口法）：装载器按「每个 reader call 之后的写窗口」绑定落点；
写回器按「每个 store call 之前最近的 push 键 + push 取值」绑定，遇到 call 即清 pending 防跨键复用。"""
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(a,cap=0x1800):
    ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap],a)); out=[]
    for k,i in enumerate(ins):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            n=ins[k+1] if k+1<len(ins) else None
            if n is None or n.mnemonic in ('nop','int3'): break
    return out
FAM={'eax':('eax','ax','al','ah'),'ebx':('ebx','bx','bl','bh'),'ecx':('ecx','cx','cl','ch'),
     'edx':('edx','dx','dl','dh'),'esi':('esi','si'),'edi':('edi','di'),'ebp':('ebp','bp')}
OWN={m:f for f,ms in FAM.items() for m in ms}
MEM=re.compile(r'^(?:(byte|word|dword) ptr )?\[esi \+ (0x[0-9a-f]+)\]$')
def memoff(o):
    m=MEM.match(o.strip()); return (m.group(1),int(m.group(2),16)) if m else (None,None)
RD={0x5295f0:'bool',0x5276d0:'int',0x528a10:'id',0x475540:'house'}
ST={0x529560:'bool',0x5275c0:'int',0x528660:'id',0x763610:'wp',0x475610:'house'}

def loader(a=0x6f1090):
    B=body(a); rows=[]; key=None
    for idx,i in enumerate(B):
        if i.mnemonic=='push':
            v=i.op_str.strip()
            if re.match(r'^0x8[0-9a-f]{5}$',v):
                vv=int(v,16)
                if P.where(vv) in ('.data','.rdata'):
                    s=P.cstr(vv)
                    if s: key=(s.decode('latin1'),vv,i.address)
        elif i.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
            t=int(i.op_str,16)
            if t in RD and key:
                # 写窗口：从 idx+1 起到下一个 call 之前，取第一条目标为 [esi+off] 的 mov
                hit=None
                for j in range(idx+1,len(B)):
                    p=B[j]
                    if p.mnemonic=='call': break
                    if p.mnemonic=='mov' and ',' in p.op_str:
                        d,src=[x.strip() for x in p.op_str.split(',',1)]
                        sz,off=memoff(d)
                        if off is not None:
                            hit=(sz,off,p.address,p.bytes.hex()); break
                rows.append(dict(key=key[0],keyaddr=key[1],keypc=key[2],kind=RD[t],rdpc=i.address,
                                 rdtarget=t,size=hit[0] if hit else None,off=hit[1] if hit else None,
                                 storepc=hit[2] if hit else None,bytes=hit[3] if hit else None))
                key=None
    return B,rows

def writer(a=0x6f1550):
    B=body(a); rows=[]; defs={}; key=None; pend=None
    for i in B:
        if i.mnemonic=='mov' and ',' in i.op_str:
            d,src=[x.strip() for x in i.op_str.split(',',1)]
            f=OWN.get(d)
            if f:
                sz,off=memoff(src)
                defs[f]=(off,i.address) if off is not None else None
        elif i.mnemonic=='push':
            v=i.op_str.strip(); f=OWN.get(v)
            if f:
                pend=defs.get(f)
            elif re.match(r'^0x8[0-9a-f]{5}$',v):
                vv=int(v,16)
                if P.where(vv) in ('.data','.rdata'):
                    s=P.cstr(vv)
                    if s: key=(s.decode('latin1'),vv,i.address)
        elif i.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
            t=int(i.op_str,16)
            if t in ST:
                rows.append(dict(key=(key[0] if key else None),keypc=(key[2] if key else None),
                                 kind=ST[t],storepc=i.address,target=t,
                                 off=(pend[0] if pend else None),readpc=(pend[1] if pend else None)))
                key=None; pend=None
            else:
                pend=None       # 跨 call 不复用寄存器定义
    return B,rows
LB,L=loader(); WB,W=writer()
print('LOADER 0x6f1090 ins=%d ret=%s rows=%d'%(len(LB),[(hex(i.address),i.op_str) for i in LB if i.mnemonic.startswith('ret')],len(L)))
for r in L: print('  L %-26s %-5s off=%s sz=%-5s rd@%x store@%s %s'%(r['key'],r['kind'],('+0x%02x'%r['off']) if r['off'] is not None else 'NONE',r['size'],r['keypc'],hex(r['storepc']) if r['storepc'] else '-',r['bytes']))
print('WRITER 0x6f1550 ins=%d ret=%s rows=%d'%(len(WB),[(hex(i.address),i.op_str) for i in WB if i.mnemonic.startswith('ret')],len(W)))
for r in W: print('  W %-26s %-5s off=%s read@%s store@%x'%(r['key'],r['kind'],('+0x%02x'%r['off']) if r['off'] is not None else 'NONE',hex(r['readpc']) if r['readpc'] else '-',r['storepc']))
Lm={r['key']:(r['kind'],r['off']) for r in L}; Wm={r['key']:(r['kind'],r['off']) for r in W}
print('\nL=%d keys  W=%d keys  same set=%s'%(len(Lm),len(Wm),set(Lm)==set(Wm)))
print('onlyL',sorted(set(Lm)-set(Wm)),'onlyW',sorted(set(Wm)-set(Lm)))
d=[k for k in sorted(set(Lm)&set(Wm)) if Lm[k]!=Wm[k]]
print('mismatch %d:'%len(d))
for k in d: print('   ',k,Lm[k],Wm[k])
print('MATCH %d keys:'%(len(set(Lm)&set(Wm))-len(d)))
print('  ',', '.join('%s:+0x%02x'%(k,Lm[k][1]) for k in sorted(set(Lm)&set(Wm)) if k not in d and Lm[k][1] is not None))
json.dump(dict(loader=L,writer=W),open('_r209/n9_pair2.json','w'),indent=1)
