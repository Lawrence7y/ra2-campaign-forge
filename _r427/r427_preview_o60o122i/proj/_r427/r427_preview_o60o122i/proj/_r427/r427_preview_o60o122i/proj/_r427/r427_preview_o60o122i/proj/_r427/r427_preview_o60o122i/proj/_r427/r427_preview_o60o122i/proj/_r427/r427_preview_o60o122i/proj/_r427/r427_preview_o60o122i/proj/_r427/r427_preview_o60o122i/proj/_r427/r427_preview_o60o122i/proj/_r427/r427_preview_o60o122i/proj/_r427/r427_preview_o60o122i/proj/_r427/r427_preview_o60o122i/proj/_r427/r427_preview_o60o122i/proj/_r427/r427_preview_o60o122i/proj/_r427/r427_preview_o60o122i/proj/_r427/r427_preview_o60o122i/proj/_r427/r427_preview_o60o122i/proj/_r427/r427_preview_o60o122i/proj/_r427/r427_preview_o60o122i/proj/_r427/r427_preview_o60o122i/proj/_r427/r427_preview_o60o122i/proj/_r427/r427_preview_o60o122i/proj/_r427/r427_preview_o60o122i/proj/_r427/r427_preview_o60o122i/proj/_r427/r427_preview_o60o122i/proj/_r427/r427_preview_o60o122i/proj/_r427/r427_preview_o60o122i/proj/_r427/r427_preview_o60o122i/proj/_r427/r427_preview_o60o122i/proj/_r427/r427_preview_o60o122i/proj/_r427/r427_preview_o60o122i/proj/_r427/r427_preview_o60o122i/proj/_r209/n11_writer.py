# -*- coding: utf-8 -*-
"""写回器 0x6f1550 取值源定稿：按寄存器族跟踪（al/cl/dl 归 32 位族），支持 add reg,0x24 的 +0x24 名称偏移、
以及 call 0x763610 的编码器路径（ecx=[esi+off] -> eax=字符串）。"""
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
FAM={'eax':('eax','ax','al','ah'),'ebx':('ebx','bx','bl','bh'),'ecx':('ecx','cx','cl','ch'),
     'edx':('edx','dx','dl','dh'),'esi':('esi','si'),'edi':('edi','di'),'ebp':('ebp','bp')}
OWN={m:f for f,ms in FAM.items() for m in ms}
MEM=re.compile(r'^(?:(byte|word|dword) ptr )?(?:\[esi \+ (0x[0-9a-f]+)\]|\[(eax|ecx|edx) \+ (0x[0-9a-f]+)\])$')
ST={0x529560:'bool',0x5275c0:'int',0x528660:'id',0x763610:'wp',0x475610:'house'}
a=0x6f1550
ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+0x1800],a)); B=[]
for k,i in enumerate(ins):
    B.append(i)
    if i.mnemonic.startswith('ret'):
        n=ins[k+1] if k+1<len(ins) else None
        if n is None or n.mnemonic in ('nop','int3'): break
defs={}; rows=[]; key=None; valsrc=None
for i in B:
    if i.mnemonic=='mov' and ',' in i.op_str:
        d,src=[x.strip() for x in i.op_str.split(',',1)]
        f=OWN.get(d)
        if f:
            m=MEM.match(src)
            if m:
                if m.group(2): defs[f]=(int(m.group(2),16),'direct',i.address)
                else: defs[f]=(int(m.group(4),16),'via:'+m.group(3),i.address)
            elif re.match(r'^0x[0-9a-f]+$',src):
                defs[f]=(int(src,16),'imm',i.address)
            else: defs.pop(f,None)
    elif i.mnemonic=='add' and ',' in i.op_str:
        d,v=[x.strip() for x in i.op_str.split(',',1)]
        f=OWN.get(d)
        if f and f in defs and re.match(r'^0x[0-9a-f]+$',v):
            off,how,pc=defs[f]; defs[f]=(off+int(v,16),how+'+0x%x'%int(v,16),pc)
    elif i.mnemonic=='push':
        v=i.op_str.strip()
        f=OWN.get(v)
        if f:
            valsrc=defs.get(f)
        elif re.match(r'^0x[0-9a-f]+$',v):
            vv=int(v,16)
            if P.where(vv) in ('.data','.rdata'):
                s=P.cstr(vv)
                if s: key=(s.decode('latin1'),vv,i.address)
    elif i.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
        t=int(i.op_str,16)
        if t==0x763610:
            # 编码器：ecx=[esi+off] -> eax 字符串
            ecx=defs.get('ecx')
            valsrc=(ecx[0],'enc(ecx=%s)'%(ecx[1]),ecx[2]) if ecx else None
            continue
        if t in ST:
            rows.append(dict(key=(key[0] if key else None),keyaddr=(key[1] if key else None),
                             keypc=(key[2] if key else None),kind=ST[t],storepc=i.address,target=t,
                             srcoff=(valsrc[0] if valsrc else None),srchow=(valsrc[1] if valsrc else None),
                             srcpc=(valsrc[2] if valsrc else None)))
            key=None; valsrc=None
        else:
            valsrc=None
print('WRITER 0x6f1550 ins=%d [0x%x,0x%x) rets=%s rows=%d'%(len(B),B[0].address,B[-1].address+B[-1].size,
      [(hex(i.address),i.op_str) for i in B if i.mnemonic.startswith('ret')],len(rows)))
for r in rows:
    print('  W %-26s %-5s key@%x src=%s (%s @%s) store@%x'%(r['key'],r['kind'],r['keypc'],
      ('+0x%02x'%r['srcoff']) if r['srcoff'] is not None else 'NONE',r['srchow'],hex(r['srcpc']) if r['srcpc'] else '-',r['storepc']))
json.dump(rows,open('_r209/n11_writer.json','w'),indent=1)
