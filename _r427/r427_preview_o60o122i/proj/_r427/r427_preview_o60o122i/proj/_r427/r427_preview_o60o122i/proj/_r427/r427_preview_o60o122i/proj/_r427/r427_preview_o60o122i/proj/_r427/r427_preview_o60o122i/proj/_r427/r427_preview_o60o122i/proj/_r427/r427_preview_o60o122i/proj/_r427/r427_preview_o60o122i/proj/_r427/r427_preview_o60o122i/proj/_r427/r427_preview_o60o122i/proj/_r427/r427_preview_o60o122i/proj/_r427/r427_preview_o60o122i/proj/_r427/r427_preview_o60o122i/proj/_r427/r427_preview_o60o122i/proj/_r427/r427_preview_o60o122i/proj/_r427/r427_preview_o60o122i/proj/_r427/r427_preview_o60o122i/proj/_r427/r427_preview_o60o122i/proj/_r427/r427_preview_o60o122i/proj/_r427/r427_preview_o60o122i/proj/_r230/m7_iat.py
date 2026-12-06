# -*- coding: utf-8 -*-
"""R230 m7：IAT 解析（0x87e848 / 0x7e11e8 / 0x7e11ec / 0x7e11d4）+ 0xd4 写站点 + 0x87e810 全局表 + 内嵌子对象 ctor"""
import sys, struct, re, collections, pefile
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
TR=[s for s in SECS if s[0]=='.text'][0]
code=DATA[TR[3]:TR[3]+TR[4]]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
ALIGNED=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'): ALIGNED[int(ops,16)].append(a)
def body(fa,maxt=4000):
    k=IDX.get(fa); out=[]
    if k is None: return out
    while k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]; out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            nx=INS[k+1] if k+1<len(INS) else None
            if nx is None: return out
            if nx[2]=='nop' or DATA[f2o(nx[0]):f2o(nx[0])+1]==b'\xcc' or nx[0] in ALIGNED: return out
        k+=1
    return out
print('=== T1 IAT 解析 ===')
pe=pefile.PE('ra2bench/gamemd.exe', fast_load=False)
IAT={}
for e in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):
    for imp in e.imports:
        if imp.address: IAT[imp.address]=imp.name.decode() if imp.name else (e.dll.decode()+f'#ord{imp.ordinal}')
print('IAT 条目',len(IAT))
for a in (0x87e848,0x7e11e8,0x7e11ec,0x7e11d4,0x87e82c):
    print('  %s -> %s'%(hex(a),IAT.get(a,'<非IAT>')))
print('\n=== T2 [reg+0xd4] 写站点（全部形态） ===')
ws=[(a,mn,ops) for a,sz,mn,ops in INS if mn=='mov' and re.match(r'dword ptr \[e[a-z]{2} \+ 0xd4\], ',ops)]
print('写站点',len(ws))
for a,mn,ops in ws:
    print('   %s %s'%(hex(a),ops))
    src=ops.split(', ')[1]
    if src.startswith('0x'): print('        imm=',src,'sec=',sec_of(int(src,16)))
    elif src.startswith('eax'):
        # 回溯前 12 条找 eax 赋值
        prev=[x for x in body(a-0x40,a) ]
        print('        前文:',[(hex(x[0]),x[2],x[3]) for x in prev][-6:])
print('\n=== T3 0x87e810 全局表引用面 ===')
for a in (0x87e810,0x87e7f8):
    hits=[]
    for x,sz,mn,ops in INS:
        if hex(a) in ops: hits.append(x)
    print(hex(a),'被引用',len(hits),'处',[hex(x) for x in hits[:10]])
print('\n=== T4 0x407440 / 0x4087f0 / 0x407a90 / 0x4084e0 / 0x4085a0 体 ===')
for f in (0x407440,0x4087f0,0x407a90,0x4084e0,0x4085a0):
    b=body(f)
    print('--- %s %d 条 [%s,%s)'%(hex(f),len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1])))
    for ad,sz,mn,ops in b[:22]: print('    %s %-18s %s'%(hex(ad),mn,ops))
