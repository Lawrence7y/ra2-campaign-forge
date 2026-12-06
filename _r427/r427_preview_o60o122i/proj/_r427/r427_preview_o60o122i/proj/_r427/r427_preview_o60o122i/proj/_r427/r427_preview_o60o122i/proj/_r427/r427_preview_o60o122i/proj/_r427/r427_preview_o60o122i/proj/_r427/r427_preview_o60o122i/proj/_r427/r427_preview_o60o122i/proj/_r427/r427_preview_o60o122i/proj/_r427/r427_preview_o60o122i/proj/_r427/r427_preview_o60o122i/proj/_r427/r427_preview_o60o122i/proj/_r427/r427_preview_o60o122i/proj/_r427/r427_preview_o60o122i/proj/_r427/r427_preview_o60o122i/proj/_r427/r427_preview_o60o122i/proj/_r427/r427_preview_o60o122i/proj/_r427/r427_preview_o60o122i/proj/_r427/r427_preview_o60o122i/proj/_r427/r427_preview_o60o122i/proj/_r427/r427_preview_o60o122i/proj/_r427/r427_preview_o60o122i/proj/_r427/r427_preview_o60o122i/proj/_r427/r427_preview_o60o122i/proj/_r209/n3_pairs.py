# -*- coding: utf-8 -*-
"""写回器 0x6f1550 的 键->取值源 配对表 + 装载器 0x6f1090 的 键->落点 配对表，双臂集合差。"""
import sys,re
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
MEMR=re.compile(r'^(byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\]$')
SINKS={0x529560:'bool',0x5275c0:'int',0x528660:'id',0x763610:'waypoint',0x475610:'house'}
def pairs(a,cap=0x1800):
    B=body(a,cap); regs={}; rows=[]
    for i in B:
        if i.mnemonic=='mov' and ',' in i.op_str:
            d,src=[x.strip() for x in i.op_str.split(',',1)]
            if re.match(r'^(eax|ebx|ecx|edx|esi|edi|ebp|al|cl|dl|bl|ah|ch|dh)$',d):
                m=MEMR.match(src)
                if m and src.startswith('dword'):
                    regs[d]=(int(m.group(2),16),'dword',i.address)
                elif m:
                    regs[d]=(int(m.group(2),16),m.group(1),i.address)
                else:
                    regs.pop(d,None)
            elif d.startswith('dword ptr [esi') or d.startswith('byte ptr [esi'):
                pass
        if i.mnemonic=='push':
            pass
        if i.mnemonic=='call':
            t=int(i.op_str,16) if re.match(r'^0x[0-9a-f]+$',i.op_str) else None
            if t in SINKS:
                # look back
                key=None;kaddr=None;src=None;saddr=None
                k=len(B)  # placeholder
                # find index of i
                idx=B.index(i)
                for j in range(idx-1,max(-1,idx-9),-1):
                    p=B[j]
                    if p.mnemonic=='push':
                        v=p.op_str.strip()
                        if re.match(r'^0x[0-9a-f]+$',v):
                            vv=int(v,16)
                            if P.where(vv) in ('.data','.rdata') and P.cstr(vv):
                                if key is None: key=(vv,P.cstr(vv).decode('latin1')); kaddr=p.address
                            elif src is None and vv>0x1000:
                                pass
                        else:
                            r=v
                            if r in regs and src is None:
                                src=regs[r]; saddr=p.address
                    elif p.mnemonic=='mov' and key is not None and src is not None:
                        break
                rows.append((i.address,t,SINKS[t],key,src,kaddr,saddr))
    return B,rows
for name,addr in (('WRITER 0x6f1550',0x6f1550),('LOADER 0x6f1090',0x6f1090)):
    B,rows=pairs(addr)
    print('='*20,name,'ins=%d ret=%s'%(len(B),[(hex(i.address),i.op_str) for i in B if i.mnemonic.startswith('ret')]))
    for r in rows:
        print('  %x sink=%s(%s) key=%s src=%s kA=%s sA=%s'%(r[0],hex(r[1]),r[2],r[3],r[4],hex(r[5]) if r[5] else None,hex(r[6]) if r[6] else None))
    print('  sinks total=%d'%len(rows))
