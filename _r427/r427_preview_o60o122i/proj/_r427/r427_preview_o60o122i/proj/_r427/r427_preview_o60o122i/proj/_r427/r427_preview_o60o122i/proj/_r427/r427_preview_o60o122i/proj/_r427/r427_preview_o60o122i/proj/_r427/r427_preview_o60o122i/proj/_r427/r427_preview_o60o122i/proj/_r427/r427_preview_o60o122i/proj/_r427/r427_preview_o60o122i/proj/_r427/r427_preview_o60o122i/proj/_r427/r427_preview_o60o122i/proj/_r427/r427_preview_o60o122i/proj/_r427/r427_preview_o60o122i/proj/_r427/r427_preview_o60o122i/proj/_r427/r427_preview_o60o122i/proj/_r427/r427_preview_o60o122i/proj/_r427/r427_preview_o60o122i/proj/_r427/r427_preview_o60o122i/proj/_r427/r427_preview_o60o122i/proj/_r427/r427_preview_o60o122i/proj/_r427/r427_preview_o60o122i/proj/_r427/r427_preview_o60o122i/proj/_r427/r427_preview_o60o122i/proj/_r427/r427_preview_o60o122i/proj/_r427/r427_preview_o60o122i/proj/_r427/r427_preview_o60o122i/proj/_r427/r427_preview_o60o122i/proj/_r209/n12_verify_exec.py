# -*- coding: utf-8 -*-
"""主会话独立复算 exec#646 的结论 A/B/C（§2.12 规则 D）"""
import sys,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;md=Cs(CS_ARCH_X86,CS_MODE_32)
TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
def lin(va,lim=3000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
def ext(va,limit=0x400):
    seen=set();todo=[va];ins=[]
    while todo:
        a=todo.pop()
        if a in seen: continue
        cur=a
        while cur<va+limit:
            if cur in seen: break
            seen.add(cur)
            o=P.r2o(cur)
            if o is None: break
            g=list(md.disasm(RAW[o:o+15],cur,count=1))
            if not g: break
            i=g[0];ins.append(i);cur=i.address+i.size
            if i.mnemonic in('ret','retn'): break
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                t=int(i.op_str,16)
                if t>=cur and t not in seen: todo.append(t)
    ins.sort(key=lambda x:x.address);return ins
R={}
for h in (0x67bb10,0x67b8f0,0x67b720):
    L=lin(h);E=ext(h)
    R['0x%06x'%h]={'lin_n':len(L),'lin_span':L[-1].address+L[-1].size-h,'lin_ret':[x.op_str for x in L if x.mnemonic in('ret','retn')],
                   'ext_n':len(E),'ext_span':E[-1].address+E[-1].size-E[0].address,
                   'ext_ret':[x.op_str for x in E if x.mnemonic in('ret','retn')],
                   'calls':['0x%06x: %s %s'%(i.address,i.mnemonic,i.op_str) for i in E if i.mnemonic=='call'],
                   'famrefs':sorted(set(m.group(0) for i in E for m in [re.search(r'0x7[0-9a-f]{5}',i.op_str)] if m and int(m.group(0),16) in (0x7eabc8,0x7eabe8,0x7eac08,0x7eac28,0x7eac48,0x7eac68,0x7eac88))),
                   'body':['0x%06x %s %s'%(i.address,i.mnemonic,i.op_str) for i in E]}
# 站点校验
for s in (0x67bbe6,0x67b9c6,0x67b810):
    o=P.r2o(s);g=list(md.disasm(RAW[o:o+15],s,count=1))
    R['site_0x%06x'%s]={'insn':'%s %s'%(g[0].mnemonic,g[0].op_str) if g else None,
      'in_host':[h for h in (0x67bb10,0x67b8f0,0x67b720) if 0<=s-h<0x200]}
json.dump(R,open('_r209/n12_verify_exec.json','w'),indent=1)
for k in ('0x67bb10','0x67b8f0','0x67b720'):
    d=R[k];print(k,'lin',d['lin_n'],d['lin_span'],d['lin_ret'],'ext',d['ext_n'],d['ext_span'],d['ext_ret'])
    print('   calls',d['calls'][:6]); print('   famrefs',d['famrefs'])
print({k:v for k,v in R.items() if k.startswith('site_')})
