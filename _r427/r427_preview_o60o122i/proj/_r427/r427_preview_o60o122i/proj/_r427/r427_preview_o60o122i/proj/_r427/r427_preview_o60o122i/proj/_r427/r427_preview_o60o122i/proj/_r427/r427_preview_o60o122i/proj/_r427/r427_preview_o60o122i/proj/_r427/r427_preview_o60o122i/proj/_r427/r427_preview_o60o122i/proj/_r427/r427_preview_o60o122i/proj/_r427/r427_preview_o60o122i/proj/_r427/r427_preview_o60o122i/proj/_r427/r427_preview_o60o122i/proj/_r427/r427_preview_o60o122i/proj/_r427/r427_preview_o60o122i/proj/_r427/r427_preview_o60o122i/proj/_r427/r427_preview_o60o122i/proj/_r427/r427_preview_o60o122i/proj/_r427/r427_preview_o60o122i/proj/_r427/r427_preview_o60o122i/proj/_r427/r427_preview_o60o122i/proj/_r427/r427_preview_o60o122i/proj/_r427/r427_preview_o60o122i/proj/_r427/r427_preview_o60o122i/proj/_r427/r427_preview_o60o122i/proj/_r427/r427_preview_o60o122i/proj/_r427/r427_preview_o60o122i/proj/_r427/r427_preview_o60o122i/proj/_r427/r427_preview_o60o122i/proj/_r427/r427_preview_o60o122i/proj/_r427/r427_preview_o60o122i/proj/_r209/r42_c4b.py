# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
cur=0; nins=0; rst=0; hits=[]
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        if '+ 0xc4]' in op and mn=='mov' and re.match(r'^(?:byte|word|dword) ptr \[e[a-d]x \+ 0xc4\], ',op):
            hits.append((a,op))
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('ins=%d rst=%d stores to [reg+0xc4]: %d'%(nins,rst,len(hits)))
intt=[h for h in hits if 0x6f0000<=h[0]<0x6f3000]
print('in 0x6f0000..0x6f3000: %d'%len(intt))
for a,op in intt: print('   0x%x %s'%(a,op))
# 全 .text 里 0x6f2xxx 附近还有谁写 +0xc4?
print('== 0x6f1550 writer body: does it touch +0xc4? ==')
def rec(entry,cap=0x600):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return ins
for f in (0x6f1550,0x6f1090):
    ii=rec(f,0x600); ks=sorted(ii)
    c4=[(hex(a),ii[a].mnemonic,ii[a].op_str) for a in ks if '0xc4]' in ii[a].op_str]
    print('  fn 0x%x ins=%d +0xc4 sites=%s'%(f,len(ii),c4))
