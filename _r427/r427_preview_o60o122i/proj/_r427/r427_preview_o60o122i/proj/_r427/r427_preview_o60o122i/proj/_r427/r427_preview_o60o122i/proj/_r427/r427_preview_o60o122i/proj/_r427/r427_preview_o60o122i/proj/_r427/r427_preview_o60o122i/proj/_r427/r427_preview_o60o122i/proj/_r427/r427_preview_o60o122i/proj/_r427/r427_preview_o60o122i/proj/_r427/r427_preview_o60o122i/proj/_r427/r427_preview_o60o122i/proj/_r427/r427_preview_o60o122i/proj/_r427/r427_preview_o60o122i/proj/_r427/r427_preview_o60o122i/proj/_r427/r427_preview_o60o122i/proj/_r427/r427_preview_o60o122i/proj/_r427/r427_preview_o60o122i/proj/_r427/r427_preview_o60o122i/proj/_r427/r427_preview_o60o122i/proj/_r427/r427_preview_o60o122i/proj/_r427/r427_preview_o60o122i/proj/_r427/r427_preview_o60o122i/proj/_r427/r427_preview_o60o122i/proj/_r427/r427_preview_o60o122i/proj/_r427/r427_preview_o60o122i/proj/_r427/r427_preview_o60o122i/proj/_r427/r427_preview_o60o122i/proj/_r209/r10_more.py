# -*- coding: utf-8 -*-
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
print('COL bytes 0x8030d8:',P.RAW[P.r2o(0x8030d8):P.r2o(0x8030d8)+0x14].hex())
for v in range(0,0x14,4): print('   +0x%x=0x%x'%(v,P.dw(0x8030d8+v)))
def rec(entry,cap=0x400):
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
for t in (0x68c030,0x510ed0,0x511850,0x410b90,0x5117d0):
    ins=rec(t,0x400); ks=sorted(ins)
    print('== 0x%x ins=%d span=[0x%x,0x%x) rets=%s'%(t,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]))
    for a in ks:
        i=ins[a]
        if t in (0x68c030,0x510ed0) or '0x1180' in i.op_str or i.mnemonic=='push' or 'call' in i.mnemonic:
            print('    0x%x %-24s %-8s %s'%(a,i.bytes.hex(),i.mnemonic,i.op_str))
# writes to 0xa8b230
cur=0; w=[]; nins=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        if '0xa8b230' in op and (mn in ('mov','lea') and op.split(',')[0].strip().startswith(('dword ptr','byte ptr','['))): w.append((a,mn,op))
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('writes to 0xa8b230: %d of ins=%d restarts=%d'%(len(w),nins,rst))
for a,mn,op in w: print('   0x%x %-6s %s'%(a,mn,op))
