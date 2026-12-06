# -*- coding: utf-8 -*-
"""R209-s17 m205（定稿）：以 77 个构造桩站点为锚，逐段绑定其后 CoRegisterClassObject 的 CLSID 常量"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;r2o=P.r2o;dw=P.dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
MD=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
tb=RAW[r2o(TLO):r2o(THI)]
def gd(va):
    o=r2o(va)
    if o is None: return '(unmapped)'
    d1,d2,d3=struct.unpack_from('<IHH',RAW,o); b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())
pat=b'\x8b\xc1\xc7\x40\x04\x00\x00\x00\x00\xc7\x00'
ctors=[];j=tb.find(pat)
while j>=0:
    va=TLO+j; vt=struct.unpack_from('<I',tb,j+11)[0]
    if tb[j+15]==0xc3: ctors.append((va,vt))
    j=tb.find(pat,j+1)
fam=[c for c in ctors if 0x7f3768<=c[1]<=0x7f3e88]
body=list(MD.disasm(RAW[r2o(0x6bb9a0):r2o(0x6bb9a0)+0x2400],0x6bb9a0))
rows=[]
for va,vt in fam:
    col=dw(vt+0x14); td=dw(col+0xc); nm=P.cstr(td+8,300).decode('latin1')
    win=[i for i in body if va<=i.address<=va+0x40]
    cro=[i for i in win if i.mnemonic=='call' and i.op_str in ('esi',)]
    clsid=None; clsite=None
    if cro:
        c=cro[0].address
        prev=[i for i in body if c-0x20<=i.address<c and i.mnemonic=='push' and i.op_str.startswith('0x')]
        if prev: clsite=prev[-1].address; clsid=int(prev[-1].op_str,16)
    rows.append((va,vt,nm,clsid,clsite))
print('段绑定成功=%d / %d'%(sum(1 for r in rows if r[3]),len(rows)))
print('\n=== 77 段：工厂 -> CLSID ===')
for va,vt,nm,cl,cs in rows:
    print('  %08x %-46s rclsid=%s %s'%(va,nm,hex(cl) if cl else '?',gd(cl) if cl else ''))
cls=[r[3] for r in rows if r[3]]
print('\nrclsid 总数=%d 去重=%d 段分布=%s'%(len(cls),len(set(cls)),sorted(set(P.where(x) for x in cls))))
print('相邻差值集合:',sorted(set(cls[i+1]-cls[i] for i in range(len(cls)-1))))
json.dump([[hex(a),hex(v),n,hex(c) if c else None,hex(s) if s else None] for a,v,n,c,s in rows],
 open('m205_rows.json','w'),indent=1,ensure_ascii=False)
