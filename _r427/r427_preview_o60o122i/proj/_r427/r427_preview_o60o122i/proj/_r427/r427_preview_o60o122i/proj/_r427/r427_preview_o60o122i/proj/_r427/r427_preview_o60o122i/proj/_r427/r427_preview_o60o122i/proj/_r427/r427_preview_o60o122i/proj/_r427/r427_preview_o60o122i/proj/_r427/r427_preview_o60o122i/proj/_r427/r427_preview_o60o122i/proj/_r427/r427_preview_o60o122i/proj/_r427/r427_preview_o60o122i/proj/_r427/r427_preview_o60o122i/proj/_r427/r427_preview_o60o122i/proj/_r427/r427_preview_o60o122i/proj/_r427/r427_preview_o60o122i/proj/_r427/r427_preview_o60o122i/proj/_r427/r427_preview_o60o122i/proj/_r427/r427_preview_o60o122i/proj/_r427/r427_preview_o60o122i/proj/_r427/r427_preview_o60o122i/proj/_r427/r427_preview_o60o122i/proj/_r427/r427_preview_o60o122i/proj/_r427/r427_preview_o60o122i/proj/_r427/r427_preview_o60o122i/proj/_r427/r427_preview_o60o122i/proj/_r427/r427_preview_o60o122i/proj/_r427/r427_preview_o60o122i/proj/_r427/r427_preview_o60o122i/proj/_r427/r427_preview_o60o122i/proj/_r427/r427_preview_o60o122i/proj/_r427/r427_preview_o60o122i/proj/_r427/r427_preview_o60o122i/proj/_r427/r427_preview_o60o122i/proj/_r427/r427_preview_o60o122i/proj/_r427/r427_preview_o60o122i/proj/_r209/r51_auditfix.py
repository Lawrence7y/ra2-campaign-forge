# -*- coding: utf-8 -*-
"""复算审计 #633 的 A8 订正：0x7f47d0 slot[26] 与 0x7eab58 slot[26] 是否同一函数"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def slots(va,lim=40):
    o=[]
    for k in range(lim):
        v=P.dw(va+4*k)
        if v is None or not (0x401000<=v<0x7e1000): break
        o.append(v)
    return o
a=slots(0x7eab58); b=slots(0x7f47d0)
print('0x7eab58 n=%d slot25=0x%x slot26=0x%x'%(len(a),a[25],a[26]))
print('0x7f47d0 n=%d slot25=0x%x slot26=0x%x'%(len(b),b[25],b[26]))
print('same slot26?',a[26]==b[26])
# 0x6f1550 首部是否 call 0x410b90
for i in md.disasm(P.RAW[P.r2o(0x6f1550):P.r2o(0x6f1550)+0x14],0x6f1550):
    print('   0x%x %-24s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
# 0x5113f0 体内 +0xc0 写点确认（审计 A5 订正）
def rec(entry,cap=0x600):
    seen=set(); work=[entry]; ins={}
    while work:
        x=work.pop()
        while x<entry+cap:
            if x in seen: break
            q=list(md.disasm(P.RAW[P.r2o(x):P.r2o(x)+16],x,count=1))
            if not q: break
            i=q[0]; seen.add(x); ins[x]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            x+=i.size
    return ins
ins=rec(0x5113f0,0x600)
print('0x51141c bytes=%s op=%s'%(ins[0x51141c].bytes.hex(),ins[0x51141c].op_str))
# 0x1b0 分配点全表
import collections
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
cur=0;nins=0;rst=0;al=[]
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for x,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=x+sz-(TLO+cur); nins+=1
        if mn=='push' and op=='0x1b0': al.append(x)
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('push 0x1b0 sites=%d %s (ins=%d rst=%d)'%(len(al),[hex(z) for z in al],nins,rst))
