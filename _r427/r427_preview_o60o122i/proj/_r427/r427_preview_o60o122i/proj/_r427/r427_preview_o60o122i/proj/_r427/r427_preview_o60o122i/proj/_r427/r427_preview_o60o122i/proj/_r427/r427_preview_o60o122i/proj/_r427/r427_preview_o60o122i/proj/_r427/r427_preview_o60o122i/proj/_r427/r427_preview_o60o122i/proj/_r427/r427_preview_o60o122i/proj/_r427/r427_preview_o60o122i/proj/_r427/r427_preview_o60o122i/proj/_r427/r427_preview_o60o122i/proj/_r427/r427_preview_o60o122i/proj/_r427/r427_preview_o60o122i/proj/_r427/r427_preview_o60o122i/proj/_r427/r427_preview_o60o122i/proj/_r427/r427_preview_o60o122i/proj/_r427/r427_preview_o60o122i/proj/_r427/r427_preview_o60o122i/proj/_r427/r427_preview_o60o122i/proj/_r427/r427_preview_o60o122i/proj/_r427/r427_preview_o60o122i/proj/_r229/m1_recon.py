# -*- coding: utf-8 -*-
"""R229 m1：末两站点 0x408080 / 0x4dc76d 的宿主函数边界、vftable 安装、调用者（一次输出全部）"""
import sys, struct, collections, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def cstr(a,n=300):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]; IDX={a:k for k,a in enumerate(ADDR)}
CALLT=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: CALLT[int(ops,16)].append((a,mn))
        except: pass
print("指令数",len(INS),"对齐 call/jmp 目标数",len(CALLT))

def back(a):
    """向回找函数起点：最近一次 ret/int3 之后紧跟 >=1 个 nop 的位置，或命中 CALLT"""
    k=IDX.get(a);
    if k is None: return None,None
    for x in range(k,-1,-1):
        ad,sz,mn,ops=INS[x]
        if mn.startswith('ret') or mn=='int3':
            nx=INS[x+1] if x+1<len(INS) else None
            if nx and nx[2]=='nop':
                return nx[0],(ad,mn)
    return None,None
def fwd(a,maxt=900):
    k=IDX.get(a); out=[]
    while k is not None and k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]
        if out and ad in CALLT and mn not in ('call','jmp'): return out,'HIT-ENTRY'
        out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            nx=INS[k+1] if k+1<len(INS) else None
            if nx is None: return out,'EOF'
            if nx[2]=='nop' or nx[0] in CALLT: return out,'END'
        k+=1
    return out,'MAXT'

# ---- COL / vftable 表（R228 m12 判据） ----
COL={}; VT={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-4):
        if w[k] not in (0,1,2) or w[k+2]!=0: continue
        if sec_of(w[k+3])!='.data' or sec_of(w[k+4])!='.rdata': continue
        nm=cstr(w[k+3]+8,300)
        if nm.startswith('.?A') and nm.endswith('@@'): COL[base+4*k]=nm
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-1):
        if w[k] in COL and sec_of(w[k+1])=='.text': VT[base+4*k]=COL[w[k]]
print("COL 数",len(COL),"vftable 数",len(VT))

def report(tag,a,offs):
    print("\n===== %s @ %s ====="%(tag,hex(a)))
    st,prev=back(a)
    print("回溯边界:",hex(st) if st else None,"前驱",prev)
    body,end=fwd(st if st else a)
    print("函数体 [%s,%s) 指令 %d 条，结束原因 %s"%(hex(body[0][0]),hex(body[-1][0]+body[-1][1]),len(body),end))
    # 函数体内 vftable 安装
    vts=[]
    for ad,sz,mn,ops in body:
        if mn=='mov' and ', 0x' in ops:
            try: v=int(ops.split(', ')[1],16)
            except: continue
            if v in VT: vts.append((ad,hex(v),VT[v]))
    print("体内 vftable 安装:",vts if vts else "0 处")
    # 关心偏移
    for off in offs:
        hits=[(hex(ad),mn,ops) for ad,sz,mn,ops in body if ('+ 0x%x]'%off) in ops or ('+0x%x]'%off) in ops]
        print("  函数体内 +0x%x 站点 %d:"%(off,len(hits)),hits[:8])
    # 调用者
    cs=CALLT.get(body[0][0],[])
    print("对齐 call/jmp 到达 %d:"%len(cs),[(hex(x),m) for x,m in cs])
    return body

b1=report('0x408080 站点',0x408080,[0xa4,0xf3,0xf2])
print("\n--- 0x408080 前后字节 ---")
print("  0x408070..0x4080a0:",byt(0x408070,0x30).hex())
print("  0x408095 起:",byt(0x408095,8).hex(), "| 0x408080 起:",byt(0x408080,8).hex())
print("  0x7c91d0 对齐 call 目标数:",len(CALLT.get(0x7c91d0,[])),[(hex(x),m) for x,m in CALLT.get(0x7c91d0,[])][:10])

b2=report('0x4dc76d 站点',0x4dc76d,[0x5d4,0x24,0xf2])
print("\n--- 0x4dc76d 上下文 ---")
print("  0x4dc740..0x4dc790:",byt(0x4dc740,0x50).hex())

# ---- e8/e9 暴力扫：确认到达数 ----
def brute(tgt):
    rel=struct.pack('<i',tgt)
    pats=[b'\xe8'+rel, b'\xe9'+rel]
    out=[]
    for p in pats:
        i=0
        while True:
            j=DATA.find(p,i)
            if j<0: break
            # 需在 .text 内
            va=None
            for n,sva,vs,raw,rs in SECS:
                if n=='.text' and raw<=j<raw+rs: va=sva+IMAGEBASE+(j-raw)
            if va: out.append((hex(va),p[0:1].hex(),hex(va+5)))
            i=j+1
    return out
for t in (0x408080,0x4dc76d,0x7c91d0):
    print("brute %s =>"%hex(t),brute(t))
