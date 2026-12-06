# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
def rec(entry,cap=0x1000):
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
ins=rec(0x6832c0,0xa00); ks=sorted(ins)
print('== all imm stores of 0x7e/0x8 vtable-ish in 0x6832c0 ==')
for a in ks:
    i=ins[a]
    if i.mnemonic=='mov' and re.search(r', 0x(7e|8|9)[0-9a-f]{4}$',i.op_str):
        print('   0x%x %-26s %s'%(a,i.bytes.hex(),i.op_str))
print('== call targets in 0x6832c0 ==')
calls=[(a,ins[a].op_str) for a in ks if ins[a].mnemonic=='call']
print(len(calls),[(hex(a),o) for a,o in calls])
print('== strings ==')
for s in (0x826180,0x82615c):
    print('  0x%x %r'%(s,P.cstr(s,120)))
def nm(td):
    b=P.cstr(td+8,200) if P.r2o(td) else None
    return b.decode('latin1') if b else None
def cls_of(vt):
    col=P.dw(vt-4); chd=P.dw(col+0x10) if col and P.r2o(col) else None
    if chd and P.r2o(chd):
        nb=P.dw(chd+8) or 0; arr=P.dw(chd+0xc) or 0
        for k in range(min(nb,12)):
            bcd=P.dw(arr+4*k); bt=P.dw(bcd); n=nm(bt) if bt else None
            if n and 'TypeList' not in n and 'Vector' not in n: return n
    return None
print('== 0x65c6d0 / 0x6c8c40 class ==')
for f in (0x65c6d0,0x6c8c40,0x65c7e0):
    ii=rec(f,0x400); kk=sorted(ii)
    print('  fn 0x%x ins=%d span=[0x%x,0x%x) rets=%s'%(f,len(ii),kk[0],ii[kk[-1]].address+ii[kk[-1]].size,[(hex(x),ii[x].bytes.hex()) for x in kk if ii[x].mnemonic.startswith('ret')]))
    for a in kk:
        if ii[a].mnemonic=='mov' and re.search(r', 0x(7e|8|9)[0-9a-f]{4}$',ii[a].op_str):
            v=int(ii[a].op_str.split(',')[1].strip(),16); print('      0x%x %-26s %s cls=%s'%(a,ii[a].bytes.hex(),ii[a].op_str,cls_of(v) if 0x7e1000<=v<0x812000 else '?'))
print('== callers of 0x52ba60 ==')
cur=0; nins=0; rst=0; cs=[]
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); nins+=1
        if mn=='call' and op=='0x52ba60': cs.append(a)
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
print('ins=%d rst=%d callers=%s'%(nins,rst,[hex(x) for x in cs]))
