# -*- coding: utf-8 -*-
"""R209 T1: INI 装载器 0x6f1090 <-> 写回器 0x6f1550 键->偏移 对称核验（双臂独立解码后集合比对）。
臂1 装载器：push imm(.data cstr)=键 -> call 读入器(0x5295f0 bool / 0x5276d0 int / 0x528a10 id / 0x475540 house)
            -> 其后首条 mov (byte|dword) ptr [esi+off], reg = 落点。
臂2 写回器：mov reg,[esi+off] 记 defs（按寄存器族取最新窄写）-> push 键 -> push reg -> call 写出器
            (0x529560 bool / 0x5275c0 int / 0x528660 id / 0x763610 wp / 0x475610 house)。
"""
import sys,re,json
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
FAM={'eax':('eax','ax','al','ah'),'ebx':('ebx','bx','bl','bh'),'ecx':('ecx','cx','cl','ch'),
     'edx':('edx','dx','dl','dh'),'esi':('esi','si'),'edi':('edi','di'),'ebp':('ebp','bp')}
OWN={}
for f,ms in FAM.items():
    for m in ms: OWN[m]=f
MEMR=re.compile(r'^(?:(byte|word|dword) ptr )?\[esi \+ (0x[0-9a-f]+)\]$')
def memoff(op):
    m=MEMR.match(op.strip())
    return (m.group(1),int(m.group(2),16)) if m else (None,None)
LOAD_RD={0x5295f0:'bool',0x5276d0:'int',0x528a10:'id',0x475540:'house'}
STORE_IT={0x529560:'bool',0x5275c0:'int',0x528660:'id',0x763610:'wp',0x475610:'house'}

def arm_loader(a):
    B=body(a); pend=None; rows=[]
    for i in B:
        if i.mnemonic=='push':
            v=i.op_str.strip()
            if re.match(r'^0x8[0-9a-f]{5}$',v):
                vv=int(v,16)
                if P.where(vv) in ('.data','.rdata'):
                    s=P.cstr(vv)
                    if s: pend=dict(key=s.decode('latin1'),keyaddr=vv,keypc=i.address)
        elif i.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
            t=int(i.op_str,16)
            if t in LOAD_RD and pend is not None:
                pend['rd']=LOAD_RD[t]; pend['rdpc']=i.address; pend['rdtarget']=t
                pend['state']='await_write'
        elif i.mnemonic=='mov' and ',' in i.op_str and pend is not None and pend.get('state')=='await_write':
            d,src=[x.strip() for x in i.op_str.split(',',1)]
            sz,off=memoff(d)
            if off is not None:
                rows.append(dict(kind=pend['rd'],key=pend['key'],keyaddr=pend['keyaddr'],keypc=pend['keyaddr'] and pend['keypc'],
                                 rdtarget=pend['rdtarget'],rdpc=pend['rdpc'],storepc=i.address,size=sz,off=off,bytes=i.bytes.hex()))
                pend=None
    return B,rows

def arm_writer(a):
    B=body(a); defs={}; pending=None; rows=[]; keyp=None
    for i in B:
        if i.mnemonic=='mov' and ',' in i.op_str:
            d,src=[x.strip() for x in i.op_str.split(',',1)]
            fam=OWN.get(d)
            if fam:
                sz,off=memoff(src)
                if off is not None: defs[fam]=(off,i.address,d)
                else: defs.pop(fam,None)
        elif i.mnemonic=='push':
            v=i.op_str.strip()
            fam=OWN.get(v)
            if fam:
                if fam in defs: pending=defs[fam]
            elif re.match(r'^0x8[0-9a-f]{5}$',v):
                vv=int(v,16)
                if P.where(vv) in ('.data','.rdata'):
                    s=P.cstr(vv)
                    if s: keyp=dict(key=s.decode('latin1'),keyaddr=vv,keypc=i.address)
        elif i.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
            t=int(i.op_str,16)
            if t in STORE_IT:
                rows.append(dict(kind=STORE_IT[t],key=(keyp['key'] if keyp else None),
                                 keyaddr=(keyp['keyaddr'] if keyp else None),
                                 keypc=(keyp['keypc'] if keyp else None),storepc=i.address,target=t,
                                 off=(pending[0] if pending else None),readpc=(pending[1] if pending else None)))
                keyp=None; pending=None
    return B,rows

LB,L=arm_loader(0x6f1090); WB,W=arm_writer(0x6f1550)
print('LOADER 0x6f1090 body=%d [0x%x,0x%x) ret=%s  rows=%d'%(len(LB),LB[0].address,LB[-1].address+LB[-1].size,
      [(hex(i.address),i.op_str,i.bytes.hex()) for i in LB if i.mnemonic.startswith('ret')],len(L)))
for r in L: print('   L %-26s kind=%-5s off=+0x%02x size=%-6s rd=%x@%x store=%x %s'%(r['key'],r['kind'],r['off'],r['size'],r['rdtarget'],r['rdpc'],r['storepc'],r['bytes']))
print('WRITER 0x6f1550 body=%d [0x%x,0x%x) ret=%s  rows=%d'%(len(WB),WB[0].address,WB[-1].address+WB[-1].size,
      [(hex(i.address),i.op_str,i.bytes.hex()) for i in WB if i.mnemonic.startswith('ret')],len(W)))
for r in W: print('   W %-26s kind=%-5s off=%s read=%s store=%x'%(r['key'],r['kind'],('+0x%02x'%r['off']) if r['off'] is not None else 'NONE',hex(r['readpc']) if r['readpc'] else '-',r['storepc']))
Lm={}; Wm={}
for r in L: Lm.setdefault(r['key'],[]).append((r['kind'],r['off']))
for r in W:
    if r['key']: Wm.setdefault(r['key'],[]).append((r['kind'],r['off']))
print('\nL 键=%d  W 键=%d  集同=%s'%(len(Lm),len(Wm),set(Lm)==set(Wm)))
print('仅L:',sorted(set(Lm)-set(Wm)));print('仅W:',sorted(set(Wm)-set(Lm)))
diff=[k for k in sorted(set(Lm)&set(Wm)) if Lm[k]!=Wm[k]]
print('偏移不一致键(%d):'%len(diff))
for k in diff: print('   %-26s L=%s W=%s'%(k,Lm[k],Wm[k]))
same=[k for k in sorted(set(Lm)&set(Wm)) if Lm[k]==Wm[k]]
print('完全一致键(%d): %s'%(len(same),', '.join('%s+0x%02x'%(k,Lm[k][0][1]) for k in same)))
json.dump(dict(loader=L,writer=W),open('_r209/n5_sym.json','w'),indent=1)
