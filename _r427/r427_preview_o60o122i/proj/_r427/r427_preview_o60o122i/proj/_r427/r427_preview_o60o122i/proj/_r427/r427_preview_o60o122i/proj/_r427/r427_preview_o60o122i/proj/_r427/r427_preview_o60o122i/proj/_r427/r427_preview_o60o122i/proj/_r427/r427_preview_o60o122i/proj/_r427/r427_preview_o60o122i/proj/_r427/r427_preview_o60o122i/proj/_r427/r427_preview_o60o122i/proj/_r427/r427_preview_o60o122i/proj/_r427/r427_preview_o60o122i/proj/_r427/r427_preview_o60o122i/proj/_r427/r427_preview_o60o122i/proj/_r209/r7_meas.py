# -*- coding: utf-8 -*-
import sys,re,struct,json,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]; THI=TLO+S['rawsize']
def rec(entry,cap=0x800):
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
G=['0xa83c98','0xa83c9c','0xa83ca0','0xa83ca4','0xa83ca5','0xa83ca8','0xa83cac']
GT=[int(x,16) for x in G]
FL=dict()
cur=0; nins=0; rst=0; sites={}
ins1180=[]
callcnt={}
CT={0x5113f0,0x5117d0,0x510ed0,0x68c030,0x5138f0,0x513940,0x513990,0x410230,0x4e6fe0,0x410800}
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        for t in GT:
            if '0x%x'%t in op:
                sites.setdefault(t,[]).append((a,mn,op))
        if '+ 0x1180]' in op or '0x1180,' in op or '0x1180]' in op: ins1180.append((a,mn,op,buf[a-(TLO+cur):a-(TLO+cur)+sz].hex()))
        if mn=='call' and re.match(r'^0x[0-9a-f]+$',op):
            t=int(op,16)
            if t in CT: callcnt.setdefault(t,[]).append(a)
    if consumed<n: cur += consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('sweep ins=%d restarts=%d sha=%s'%(nins,rst,hashlib.sha256(P.RAW).hexdigest()[:12]))
def cls(mn,op):
    tgt=None
    # destination memory?
    parts=op.split(',')
    if len(parts)==2 and ('0x' in parts[0]): tgt='W'
    return {'mov':'W' if len(parts)==2 and parts[0].strip().startswith(('[','byte ptr','dword ptr','word ptr')) else 'R',
            'cmp':'R','test':'R','lea':'A','push':'R','add':'R','or':'R'}.get(mn,'?')
for t in GT:
    ss=sites.get(t,[])
    rw={}
    for a,mn,op in ss:
        if mn=='mov' and ',' in op:
            d=op.split(',')[0]
            k='W' if ('[' in d and 'ptr' in d) or d.strip().startswith('[') else 'R'
        elif mn in ('cmp','test','push'): k='R'
        elif mn=='lea': k='A'
        elif mn in ('add','inc','dec','or','and','xchg'): k='RW'
        else: k=mn
        rw[k]=rw.get(k,0)+1
    print('G 0x%x where=%s hits=%d rw=%s'%(t,P.where(t),len(ss),rw))
    for a,mn,op in ss: print('     0x%x %-8s %s -> %s'%(a,mn,op,'W' if (mn=='mov' and '[' in op.split(',')[0]) else ''))
print('--- 0x1180 instructions: %d'%len(ins1180))
for a,mn,op,h in ins1180[:60]: print('   0x%x %-10s %-40s %s'%(a,mn,op,h))
print('--- call counts')
for t in sorted(CT): print('  0x%x = %d %s'%(t,len(callcnt.get(t,[])),[hex(x) for x in callcnt.get(t,[])][:12]))
print('--- TypeList ctors')
for t in (0x5138f0,0x513940,0x513990,0x410230):
    ins=rec(t,0x300); ks=sorted(ins)
    print('  0x%x ins=%d span=[0x%x,0x%x) rets=%s'%(t,len(ins),ks[0],ins[ks[-1]].address+ins[ks[-1]].size,[(hex(a),ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]))
    for a in ks: print('      0x%x %-22s %-8s %s'%(a,ins[a].bytes.hex(),ins[a].mnemonic,ins[a].op_str))
