# -*- coding: utf-8 -*-
"""0x511850 (slot[25] House INI 装载器) 键->偏移全表：按 call 站点后置绑定"""
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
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
ins=rec(0x511850,0x1000); ks=sorted(ins)
def cstr(va):
    b=P.cstr(va,64); 
    return b.decode('latin1') if b else None
rows=[]
# float 组：fld [ebx+X] ... push key ... call 0x5283d0 ... fstp [ebx+X]
for idx,a in enumerate(ks):
    if ins[a].mnemonic=='call' and ins[a].op_str=='0x5283d0':
        pre=[x for x in ks if x<a][-10:]; post=[x for x in ks if x>a][:4]
        fld=[(x,re.match(r'^dword ptr \[ebx \+ (0x[0-9a-f]+)\]$',ins[x].op_str)) for x in pre if ins[x].mnemonic=='fld']
        fld=[(x,int(m.group(1),16)) for x,m in fld if m]
        key=[(x,int(mm.group(1),16)) for x in pre for mm in [re.search(r'^push (0x8[0-9a-f]{5})$',ins[x].op_str)] if mm]
        fst=[(x,int(m.group(1),16)) for x in post for m in [re.match(r'^dword ptr \[ebx \+ (0x[0-9a-f]+)\]$',ins[x].op_str)] if m and ins[x].mnemonic.startswith('fst')]
        if key and fld:
            rows.append(('float',cstr(key[-1][1]),hex(fld[-1][1]),hex(fst[0][1]) if fst else None,hex(a)))
# 字符串组：push len; lea ecx buf; push default; push key; push section; call 0x528a10
for a in ks:
    if ins[a].mnemonic=='call' and ins[a].op_str=='0x528a10':
        pre=[x for x in ks if x<a][-8:]
        key=[(x,int(mm.group(1),16)) for x in pre for mm in [re.search(r'^push (0x8[0-9a-f]{5})$',ins[x].op_str)] if mm]
        rows.append(('str',cstr(key[-1][1]) if key else None,None,None,hex(a)))
# bool 组：push imm/0; call 0x5295f0(ret 0xc; 参数 section,key,默认)
for a in ks:
    if ins[a].mnemonic=='call' and ins[a].op_str=='0x5295f0':
        pre=[x for x in ks if x<a][-8:]
        key=[(x,int(mm.group(1),16)) for x in pre for mm in [re.search(r'^push (0x8[0-9a-f]{5})$',ins[x].op_str)] if mm]
        rows.append(('bool',cstr(key[-1][1]) if key else None,None,None,hex(a)))
rows.sort(key=lambda r:(r[0],r[1] or ''))
print('== House INI loader key table (%d rows) =='%len(rows))
for t,k,o1,o2,a in rows: print('   %-5s %-26s off=%-6s fstp=%-6s @%s'%(t,k,o1,o2,a))
json.dump(rows,open('/home/t628/projects/ra2-campaign-forge/_r209/keys_511850.json','w'),ensure_ascii=False,indent=1)
# 逐类计数
from collections import Counter
print('counts',Counter(r[0] for r in rows))
# bool 组默认值
bl=[]
for a in ks:
    if ins[a].mnemonic=='call' and ins[a].op_str=='0x5295f0':
        pre=[x for x in ks if x<a][-8:]
        s=[ (hex(x),ins[x].mnemonic,ins[x].op_str) for x in pre]
        bl.append((hex(a),s))
print('== bool call contexts (前 6) ==')
for x in bl[:6]: print(x)
