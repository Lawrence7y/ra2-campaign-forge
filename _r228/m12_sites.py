# -*- coding: utf-8 -*-
"""R228 m12：+0xf2/+0xf3 全部站点按『所属函数入口 + 所在类 vftable』归类（R227 口径补强）"""
import sys, struct, bisect, collections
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
CALLT=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn=='call' and ops.startswith('0x'): CALLT[int(ops,16)].append(a)
# COL → vftable（R213 判据：COL+4 之后一次出现 .text 指针的地方即 vftable，用「COL 地址前驱」反查）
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
        COL[base+4*k]=dict(mdisp=s32(w[k+1]),name=nm)
# vftable 起点 = 某 dword 值为 COL 地址，且其后是 .text 指针
VT={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-1):
        if w[k] in COL and sec_of(w[k+1])=='.text':
            VT[base+4*k]=w[k]
print("vftable 数 =",len(VT))
def vt_of_objwrite(fnstart, fnend):
    """在该函数体内的 mov [reg],imm 里找 imm 是 vftable 的，返回 (vftable_addr, COL名)"""
    out=[]
    k=IDX.get(fnstart)
    if k is None: return out
    for x in range(k,len(INS)):
        ad,sz,mn,ops=INS[x]
        if ad>=fnend: break
        if mn=='mov' and ', 0x' in ops:
            try: v=int(ops.split(', ')[1],16)
            except: continue
            if v in VT: out.append((v,COL[VT[v]]['name'],ad))
    return out
def fn_start(a):
    """向回找最近一处 ret/int3 后接 >=1 个 nop，或 CALLT 入口"""
    k=IDX.get(a)
    if k is None: return None
    for x in range(k,-1,-1):
        ad,sz,mn,ops=INS[x]
        if mn.startswith('ret') and DATA[f2o(ad+sz):f2o(ad+sz)+1]==b'\x90':
            return INS[x+1][0] if x+1<len(INS) else None
    return None
def fn_end(a):
    k=IDX.get(a)
    while k<len(INS):
        ad,sz,mn,ops=INS[k]
        k+=1
        if mn.startswith('ret') and DATA[f2o(ad+sz):f2o(ad+sz)+1]==b'\x90':
            return ad+sz
    return None
print("\n== A +0xf2 / +0xf3 全部读写站点（对齐口径）==")
rows=[]
for off,name in ((0xf2,'+0xf2'),(0xf3,'+0xf3')):
    for ad,sz,mn,ops in INS:
        if ('[esi + 0x%x]'%off) in ops or ('[esi+0x%x]'%off) in ops:
            isw = mn=='mov' and ops.split(',')[0].strip().endswith(']')
            rows.append((ad,name,mn,ops,isw))
for ad,name,mn,ops,isw in sorted(rows):
    print("  %08x %s %-6s %-42s %s"%(ad,name,mn,ops,'WRITE' if isw else 'read'))
print("  +0xf2 站点 %d（写 %d） / +0xf3 站点 %d（写 %d）"%(
    len([r for r in rows if r[1]=='+0xf2']),len([r for r in rows if r[1]=='+0xf2' and r[4]]),
    len([r for r in rows if r[1]=='+0xf3']),len([r for r in rows if r[1]=='+0xf3' and r[4]])))
print("\n== B 站点所属函数与类 ==")
seen=set()
for ad,name,mn,ops,isw in sorted(rows):
    fs=fn_start(ad)
    if fs is None: print("  %08x 无法定位函数入口"%ad); continue
    fe=fn_end(fs)
    v=vt_of_objwrite(fs,fe)
    key=(fs,tuple(x[0] for x in v))
    print("  %08x %-5s func=[%08x,%08x) vt=%s"%(ad,name,fs,fe,[(hex(a),n) for a,n,_ in v]))
    seen.add(key)
print("\n== C 0x408080 与 0x6f06e0 体内 vftable 写入 ==")
for fs in (0x408080,0x6f06e0):
    fe=fn_end(fs); v=vt_of_objwrite(fs,fe)
    print("  func %08x..%08x vt=%s"%(fs,fe,[(hex(a),n,hex(s)) for a,n,s in v]))
print("\n== D 0x7f47d0 前驱 COL ==")
pre=dwh(0x7f47d0-4); print("  %08x -> COL %s"%(pre,COL.get(pre)))
pre=dwh(0x7e2000-4); print("  0x7e2000 前驱 %08x -> COL %s"%(pre,COL.get(pre)))
