# -*- coding: utf-8 -*-
import sys,struct,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
md=Cs(CS_ARCH_X86,CS_MODE_32)
def inr(v,r): return r[0]<=v<r[1]
def bd(va,lim=2000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
def fp(va):
    ins=bd(va); return (len(ins),ins[-1].address+ins[-1].size-va,[x.op_str for x in ins if x.mnemonic=='ret'])
def vt(vf,mx=400):
    s=[];c=vf
    while len(s)<=mx:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
def tdn(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,300)
    return n.decode('latin1') if n and n.startswith(b'.?AV') else None
def tname(vf):
    c=P.dw(vf-4); return tdn(P.dw(c+0xc)) if c else None
OFF=re.compile(r'\[(e[a-z]{2}|esp|esi|edi|ecx|edx|ebx)\s*\+\s*(0x[0-9a-f]+)\]')
def fields(va):
    ins=bd(va); s=set(); w=set()
    for i in ins:
        for m in OFF.finditer(i.op_str):
            off=int(m.group(2),16)
            if off==0: continue
            s.add(off)
            # 写：目标操作数是第一个 [reg+off]
            op=i.op_str
            if op.startswith(('mov','add','sub','and','or','xor','inc','dec','shl','shr')) and OPFIRST(i,off):
                w.add(off)
    return sorted(s),sorted(w)
def OPFIRST(i,off):
    # 取第一个操作数范围内的偏移
    op=i.op_str
    k=op.find(',')
    first=op if k<0 else op[:k]
    return ('0x%x'%off) in first and '[' in first
def vfptr_writes(va):
    ins=bd(va); out=[]
    for i in ins:
        if i.mnemonic=='mov' and re.search(r'mov dword ptr \[[a-z]{2,3}(\s*\+\s*0x[0-9a-f]+)?\], 0x7[0-9a-f]{5}',i.op_str):
            out.append(('0x%06x'%i.address,i.op_str))
    return out
R={}
BASE=0x7eac28; TL=0x7e4dd8
R['vc']={k:{'va':'0x%06x'%vt(BASE)[k],'fp':fp(vt(BASE)[k]),'fields':fields(vt(BASE)[k]),'vfptr_w':vfptr_writes(vt(BASE)[k])} for k in range(7)}
R['tl']={k:{'va':'0x%06x'%vt(TL)[k],'fp':fp(vt(TL)[k]),'fields':fields(vt(TL)[k]),'vfptr_w':vfptr_writes(vt(TL)[k])} for k in range(7)}
for t in (0x7e18fc,0x7e5c54,0x7e6060):
    s=vt(t)
    R['tbl_%06x'%t]={'name':tname(t),'n':len(s),
      'slots':[{'k':k,'va':'0x%06x'%v,'fp':fp(v),'vfptr_w':vfptr_writes(v)} for k,v in enumerate(s[:7])]}
json.dump(R,open('_r209/n6_fields.json','w'),indent=1)
print('=== VectorClass 0x7eac28 field-touch ===')
for k in range(7): print(k,R["vc"][k]['va'],R["vc"][k]['fp'],'fields',R["vc"][k]['fields'],'vfw',R["vc"][k]['vfptr_w'])
print('=== TypeList 0x7e4dd8 field-touch ===')
for k in range(7): print(k,R["tl"][k]['va'],R["tl"][k]['fp'],'fields',R["tl"][k]['fields'],'vfw',R["tl"][k]['vfptr_w'])
print('=== 3 non-container tables slot0..6 ===')
for t in (0x7e18fc,0x7e5c54,0x7e6060):
    d=R['tbl_%06x'%t]; print(d['name'],'nslots',d['n'])
    for s in d['slots']: print('  ',s['k'],s['va'],s['fp'],'vfw',s['vfptr_w'])
