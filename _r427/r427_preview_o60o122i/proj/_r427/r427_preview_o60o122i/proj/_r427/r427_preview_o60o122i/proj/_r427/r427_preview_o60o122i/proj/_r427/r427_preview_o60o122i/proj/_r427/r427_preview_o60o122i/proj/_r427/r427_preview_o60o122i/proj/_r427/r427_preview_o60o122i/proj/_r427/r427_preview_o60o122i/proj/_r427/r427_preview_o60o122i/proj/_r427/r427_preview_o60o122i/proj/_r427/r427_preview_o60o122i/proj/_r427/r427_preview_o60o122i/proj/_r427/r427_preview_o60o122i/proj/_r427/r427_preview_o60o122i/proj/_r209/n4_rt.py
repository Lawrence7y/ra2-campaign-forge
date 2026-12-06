# -*- coding: utf-8 -*-
"""键->偏移 双向对称表：LOADER 0x6f1090 (读 INI 写对象) vs WRITER 0x6f1550 (读对象写 INI)。
方法：单遍状态机。push reg 记录最近一次 mov reg,[esi+off] 的 (off,addr)；push imm(.data cstr) 记为 key；
      call 命中 sink 表即发射一行。此规则不用回溯猜窗口，可复算。"""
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
SINK={0x529560:'bool',0x5275c0:'int',0x528660:'sid',0x528a10:'lid',0x763610:'wp',0x475610:'house'}
REGS=('eax','ebx','ecx','edx','esi','edi','ebp','al','ah','bl','ch','cl','dh','dl')
MEM=re.compile(r'^(?:byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\]$')
def scan(a):
    B=body(a); defs={}; rows=[]; pend_key=None; pend_src=None
    for i in B:
        if i.mnemonic=='mov' and ',' in i.op_str:
            d,src=[x.strip() for x in i.op_str.split(',',1)]
            if d in REGS:
                m=MEM.match(src)
                if m: defs[d]=(int(m.group(1),16),i.address)
                elif re.match(r'^0x[0-9a-f]+$',src):
                    defs.pop(d,None)   # 常量写覆盖，无对象偏移
                else:
                    defs.pop(d,None)
        elif i.mnemonic=='push':
            v=i.op_str.strip()
            if v in REGS:
                if v in defs: pend_src=defs[v]
            elif re.match(r'^0x[0-9a-f]+$',v):
                vv=int(v,16)
                if P.where(vv) in ('.data','.rdata'):
                    s=P.cstr(vv)
                    if s: pend_key=(vv,s.decode('latin1'),i.address)
        elif i.mnemonic=='call' and re.match(r'^0x[0-9a-f]+$',i.op_str):
            t=int(i.op_str,16)
            if t in SINK:
                rows.append(dict(call=i.address,sink=t,kind=SINK[t],key=pend_key,
                                 srcoff=pend_src[0] if pend_src else None,
                                 srcaddr=pend_src[1] if pend_src else None))
                pend_key=None; pend_src=None
    return B,rows
out={}
for nm,ad in (('LOADER',0x6f1090),('WRITER',0x6f1550)):
    B,rows=scan(ad)
    out[nm]=(B,rows)
    rts=[(hex(i.address),i.op_str,i.bytes.hex()) for i in B if i.mnemonic.startswith('ret')]
    print('%s body=%d [0x%x,0x%x) ret=%s sinks=%d'%(nm,len(B),B[0].address,B[-1].address+B[-1].size,rts,len(rows)))
    for r in rows:
        print('   %x %-4s key=%-26s src=+0x%02x @%s'%(r['call'],r['kind'],
              (r['key'][1] if r['key'] else 'NONE'),
              (r['srcoff'] if r['srcoff'] is not None else -1),
              (hex(r['srcaddr']) if r['srcaddr'] else '-')))
L={}
for r in out['LOADER'][1]:
    if r['key']: L.setdefault(r['key'][1],[]).append((r['kind'],r['srcoff']))
W={}
for r in out['WRITER'][1]:
    if r['key']: W.setdefault(r['key'][1],[]).append((r['kind'],r['srcoff']))
print('\n=== 对称核验 ===')
print('LOADER 键数=%d  WRITER 键数=%d  键集相同=%s'%(len(L),len(W),set(L)==set(W)))
only_l=set(L)-set(W); only_w=set(W)-set(L)
print('仅 LOADER:',sorted(only_l),' 仅 WRITER:',sorted(only_w))
bad=[]
for k in sorted(set(L)&set(W)):
    a=L[k]; b=W[k]
    same = (a==b)
    if not same: bad.append((k,a,b))
    print('  %-26s L=%s W=%s %s'%(k,a,b,'OK' if same else 'DIFF'))
print('DIFF 条数=%d'%len(bad))
