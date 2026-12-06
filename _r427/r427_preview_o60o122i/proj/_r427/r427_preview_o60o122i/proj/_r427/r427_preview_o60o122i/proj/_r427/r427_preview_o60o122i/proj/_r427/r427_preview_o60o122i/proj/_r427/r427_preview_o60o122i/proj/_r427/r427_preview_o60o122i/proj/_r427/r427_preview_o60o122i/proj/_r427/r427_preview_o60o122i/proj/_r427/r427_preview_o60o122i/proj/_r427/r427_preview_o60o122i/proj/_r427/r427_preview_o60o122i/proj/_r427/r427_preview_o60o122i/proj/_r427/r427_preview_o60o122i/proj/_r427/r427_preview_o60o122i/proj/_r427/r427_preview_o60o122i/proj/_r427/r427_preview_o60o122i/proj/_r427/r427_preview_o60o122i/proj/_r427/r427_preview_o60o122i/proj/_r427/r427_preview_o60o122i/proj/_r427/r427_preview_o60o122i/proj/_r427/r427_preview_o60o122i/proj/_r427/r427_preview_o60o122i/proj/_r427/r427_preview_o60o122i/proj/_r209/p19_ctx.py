# -*- coding: utf-8 -*-
"""对「字节级多出、解码级没有」的候选逐个给上下文，判定线性扫是否在该点 desync。
判据：打印 linear-sweep 覆盖 c 的那条指令；若该指令是典型 desync 产物(add [reg],al / add [eax+..],ch 等)
则线性扫在该点不可信，候选记为 UNKNOWN；否则候选为假命中。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
lo=S['lo']; data=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
def sweeper():
    cur=lo; end=lo+S['vsize']; out=[]
    while cur<end:
        n=min(0x10000,end-cur)
        for a,sz,mn,op in md.disasm_lite(P.RAW[P.r2o(cur):P.r2o(cur)+n],cur): out.append((a,sz,mn,op))
        cur+=n
    return out
SW=sweeper(); print('sweep ins=%d'%len(SW))
def cover(c):
    for a,sz,mn,op in SW:
        if a<=c<a+sz: return (a,sz,mn,op)
        if a>c: return None
    return None
TGT={0x410a60:[0x6cea3b,0x6e843b],0x410b90:[0x6e851c],0x475540:[0x500a05],0x475610:[],0x510f60:[]}
# recompute extras
cand={}
for t in TGT:
    cand[t]=[]
    for i in range(len(data)-5):
        if data[i]==0xE8 and lo+i+5+struct.unpack_from('<i',data,i+1)[0]==t: cand[t].append(lo+i)
for t,ex in TGT.items():
    dec={a for a,sz,mn,op in SW if mn=='call' and op=='0x%x'%t}
    extra=[c for c in cand[t] if c not in dec]
    print('=== target 0x%x bytes=%d decoded=%d extra=%s'%(t,len(cand[t]),len(dec),[hex(x) for x in extra]))
    for c in extra:
        cv=cover(c)
        print('   cand 0x%x ; sweep covers with %s'%(c, ('0x%x sz=%d %s %s'%cv) if cv else 'NOTHING'))
        # context print
        for i in list(md.disasm(P.RAW[P.r2o(c-0x18):P.r2o(c-0x18)+0x30],c-0x18)):
            mark='   <<CAND' if i.address==c else ''
            print('      %04x %-20s %s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,mark))
