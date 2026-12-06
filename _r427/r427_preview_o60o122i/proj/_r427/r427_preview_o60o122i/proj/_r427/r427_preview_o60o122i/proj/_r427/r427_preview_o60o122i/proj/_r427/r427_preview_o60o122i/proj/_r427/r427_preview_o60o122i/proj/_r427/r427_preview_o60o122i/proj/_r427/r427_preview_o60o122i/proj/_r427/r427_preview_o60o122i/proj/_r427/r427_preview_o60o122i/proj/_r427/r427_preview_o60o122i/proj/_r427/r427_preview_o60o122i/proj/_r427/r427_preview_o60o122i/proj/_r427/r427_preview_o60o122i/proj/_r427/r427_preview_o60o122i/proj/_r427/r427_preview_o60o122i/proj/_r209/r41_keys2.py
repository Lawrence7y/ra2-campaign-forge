# -*- coding: utf-8 -*-
"""0x511850 键->偏移全表 v2：修正 push 操作数正则（op_str 无 push 前缀）"""
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from collections import Counter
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
    b=P.cstr(va,64); return b.decode('latin1') if b else None
GROUP={'0x5283d0':'float','0x528a10':'str','0x5295f0':'bool','0x528660':'wbool'}
rows=[]
for a in ks:
    if ins[a].mnemonic!='call': continue
    g=GROUP.get(ins[a].op_str)
    if not g: continue
    pre=[x for x in ks if x<a][-10:]; post=[x for x in ks if x>a][:6]
    keys=[(x,int(m.group(1),16)) for x in pre for m in [re.match(r'^0x(8[0-9a-f]{5})$',ins[x].op_str)] if m and ins[x].mnemonic=='push']
    row={'group':g,'call':hex(a),'key':cstr(keys[-1][1]) if keys else None,
         'keyva':hex(keys[-1][1]) if keys else None}
    # float: fld [ebx+X] ... fstp [ebx+X]
    fld=[int(m.group(1),16) for x in pre for m in [re.match(r'^dword ptr \[ebx \+ (0x[0-9a-f]+)\]$',ins[x].op_str)] if m and ins[x].mnemonic=='fld']
    fst=[int(m.group(1),16) for x in post for m in [re.match(r'^dword ptr \[ebx \+ (0x[0-9a-f]+)\]$',ins[x].op_str)] if m and ins[x].mnemonic.startswith('fst')]
    if fld: row['off_read']=hex(fld[-1])
    if fst: row['off_write']=hex(fst[0])
    # 其它组：读默认值的 mov reg, [ebx+X] 与写回 mov [ebx+X], al
    defs=[(x,int(m.group(2),16),m.group(1)) for x in pre for m in [re.match(r'^([a-z]{2}), (?:byte|word|dword) ptr \[ebx \+ (0x[0-9a-f]+)\]$',ins[x].op_str)] if m and ins[x].mnemonic=='mov']
    if defs: row['default_read_off']=hex(defs[-1][1]); row['default_reg']=defs[-1][2]
    wb=[(x,int(m.group(1),16),m.group(2)) for x in post for m in [re.match(r'^(?:byte|word|dword) ptr \[ebx \+ (0x[0-9a-f]+)\], ([a-z0-9]+)$',ins[x].op_str)] if m and ins[x].mnemonic=='mov' and m.group(2) in ('al','ax','eax','cl','dl')]
    if wb: row['writeback_off']=hex(wb[0][1]); row['writeback_val']=wb[0][2]
    rows.append(row)
print('rows=%d groups=%s'%(len(rows),Counter(r['group'] for r in rows)))
for r in rows:
    print('   %-5s key=%-24s keyva=%-9s read=%-6s write=%-6s defread=%-6s wb=%-6s call=%s'%(
        r['group'],r['key'],r.get('keyva'),r.get('off_read'),r.get('off_write'),r.get('default_read_off'),r.get('writeback_off'),r['call']))
json.dump(rows,open('/home/t628/projects/ra2-campaign-forge/_r209/keys_511850.json','w'),ensure_ascii=False,indent=1)
