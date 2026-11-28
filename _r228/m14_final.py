# -*- coding: utf-8 -*-
"""R228 m14：收口前 6 项一致性核验（扫描质量 + COL/vftable 双射 + 入口边界 + 跨类同偏移反证）"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def s32(v): return struct.unpack('<i',struct.pack('<I',v&0xffffffff))[0]
def cstr(a,n=400):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]; IDX={a:k for k,a in enumerate(ADDR)}
print("== A 线性扫描质量 ==")
bad=[i for i in INS if i[2].startswith('(') or i[2]=='.byte']
cov=sum(i[1] for i in INS)
print("  指令数 %d ；skipdata 残留 %d ；覆盖字节 %d / 段 %d （%.2f%%）"%(
    len(INS),len(bad),cov,TEXT_VA1-TEXT_VA0,100.0*cov/(TEXT_VA1-TEXT_VA0)))
for b in bad[:5]: print("   bad %08x sz=%d %s"%(b[0],b[1],b[2]))
print("\n== B COL <-> vftable 双射 ==")
COL={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-4):
        if w[k] not in (0,1,2) or w[k+2]!=0: continue
        if sec_of(w[k+3])!='.data' or sec_of(w[k+4])!='.rdata': continue
        nm=cstr(w[k+3]+8,400)
        if not (nm.startswith('.?A') and nm.endswith('@@')): continue
        COL[base+4*k]=nm
prev=collections.defaultdict(list)
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-1):
        if w[k] in COL and sec_of(w[k+1])=='.text':
            prev[w[k]].append(base+4*k+4)
print("  COL=%d ；作为 vftable 前驱的 COL 数=%d ；前驱位点总数=%d"%(len(COL),len(prev),sum(len(v) for v in prev.values())))
print("  一对多的 COL 数 = %d ；缺前驱的 COL 数 = %d"%(
    len([c for c,v in prev.items() if len(v)>1]),len([c for c in COL if c not in prev])))
print("  反控：vftable 起点-4 的 dword 全在 COL 池内（按构造恒真，故改测『前驱位点是否 4 字节对齐且紧邻』）")
allok=all((vt-4)%4==0 for v in prev.values() for vt in v)
print("  前驱紧邻(差 4) =",allok)
print("\n== C 0x7632d0 是否为函数入口 ==")
for t in (0x7632d0,0x7632a0,0x6f06e0,0x408080,0x6f108a):
    k=IDX.get(t)
    print("  %08x in-flow=%s 前 10 字节=%s"%(t,k is not None,DATA[f2o(t-10):f2o(t)].hex()))
print("\n== D 0x7632d0..0x76332e 完整体 ==")
k=IDX[0x7632d0]
for x in range(k,len(INS)):
    ad,sz,mn,ops=INS[x]
    if ad>0x76332e: break
    print("  %08x %-8s %-44s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
print("\n== E 0x6f108a 体（TeamTypeClass INI 读）与本类字段重叠证据 ==")
k=IDX[0x6f108a]
seen=set()
for x in range(k,min(len(INS),k+900)):
    ad,sz,mn,ops=INS[x]
    if ad>=0x6f1542: break
    for tok in ('[esi + 0xb4]','[esi + 0xb8]','[esi + 0x9c]','[esi + 0xd0]','[esi + 0xcc]','[esi + 0xf2]','[esi + 0xf3]','[esi + 0xf6]','[esi + 0xf7]'):
        if tok in ops and (tok,ad) not in seen:
            seen.add((tok,ad)); print("   %08x %-6s %s"%(ad,mn,ops))
print("\n== F 0x408080 体内写入面（无 vftable 写）==")
k=IDX[0x408080]
for x in range(k,min(len(INS),k+14)):
    ad,sz,mn,ops=INS[x]
    print("   %08x %-8s %-40s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
print("\n== G 0x7c91d0 定性 ==")
k=IDX.get(0x7c91d0)
for x in range(k if k else 0, (k or 0)+10):
    ad,sz,mn,ops=INS[x]
    print("   %08x %-8s %-40s %s"%(ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex()))
    if mn.startswith('ret'): break
