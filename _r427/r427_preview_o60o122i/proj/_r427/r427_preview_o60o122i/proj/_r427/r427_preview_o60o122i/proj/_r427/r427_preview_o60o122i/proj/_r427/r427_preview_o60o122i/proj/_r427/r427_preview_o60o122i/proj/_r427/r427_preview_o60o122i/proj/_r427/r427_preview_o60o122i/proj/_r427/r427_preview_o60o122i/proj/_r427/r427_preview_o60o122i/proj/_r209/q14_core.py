# -*- coding: utf-8 -*-
"""核心复算：三拷贝赋值/三拷贝构造/装载器往返/0x7c8e17/0x7c8b3d/ret 立即数。"""
import sys, re, json, hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x2000):
    seen=set(); work=[entry]; out={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            o=P.r2o(a)
            if o is None: break
            b=list(md.disasm(P.RAW[o:o+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); out[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t); 
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return out
R={}
S3=[0x512bd0,0x512fa0,0x513370]
for t in S3:
    ins=body(t); ks=sorted(ins)
    R['%x'%t]={'n':len(ins),'span':[hex(ks[0]),hex(ins[ks[-1]].address+ins[ks[-1]].size)],
      'span_bytes':ins[ks[-1]].address+ins[ks[-1]].size-ks[0],
      'rets':[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')],
      'fields':sorted({o for a in ks for o in re.findall(r'\[(?:esi|edi) \+ 0x([0-9a-f]+)\]',ins[a].op_str)}),
      'slot3':[(hex(a)) for a in ks if ins[a].op_str=='dword ptr [eax + 0xc]'],
      'calls':[(hex(a),ins[a].op_str) for a in ks if ins[a].mnemonic=='call']}
print(json.dumps({k:{kk:vv for kk,vv in v.items()} for k,v in R.items()},indent=1))
# copy ctors
for t in (0x513860,0x513740,0x5137d0,0x512d30,0x5134d0,0x7c8e17,0x7c8b3d,0x7c9442,0x7258d0):
    ins=body(t); ks=sorted(ins)
    print('0x%x n=%d span=[0x%x,0x%x) rets=%s writes18=%s'%(t,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,
      [(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')],
      [(hex(a),ins[a].op_str) for a in ks if '0x18]' in ins[a].op_str]))
# temp +0x18 sources in loader
L=body(0x511850)
for pat in ('dword ptr [esp + 0x28]','dword ptr [esp + 0x48]','dword ptr [esi + 0x18]','[edi + 0x18]'):
    print(pat,'->',[(hex(a),L[a].mnemonic) for a in sorted(L) if L[a].op_str==pat or (pat in L[a].op_str)])
