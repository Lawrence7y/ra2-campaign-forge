# -*- coding: utf-8 -*-
"""R229 m2：修正 m1 回溯（须跳过连续 NOP），并做 vftable 槽成员/真实 rel32 到达/调用者类归属"""
import sys, struct, collections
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
TEXT_RAW=next(s for s in SECS if s[0]=='.text')[3]
TEXT_RS=next(s for s in SECS if s[0]=='.text')[4]

def back(a):
    k=IDX.get(a)
    if k is None: return None,None
    for x in range(k,-1,-1):
        ad,sz,mn,ops=INS[x]
        if mn.startswith('ret') or mn=='int3':
            y=x+1
            while y<len(INS) and INS[y][2]=='nop': y+=1
            if y<len(INS):
                nxt=INS[y]
                if nxt[0] in FTGT or DATA[f2o(nxt[0]):f2o(nxt[0])+1] in (b'\x55',b'\x56',b'\x53'): return nxt[0],(hex(ad),mn)
                return nxt[0],(hex(ad),mn)
    return None,None
def fwd(a,maxt=1200):
    k=IDX.get(a); out=[]
    while k is not None and k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]
        if out and ad in FTGT and mn not in ('call','jmp'): return out,'HIT-ENTRY'
        out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            y=k+1
            while y<len(INS) and INS[y][2]=='nop': y+=1
            return out,'END@%s'%(hex(INS[y][0]) if y<len(INS) else 'EOF')
        k+=1
    return out,'MAXT'

# ---- COL / vftable ----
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
VT={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-1):
        if w[k] in COL and sec_of(w[k+1])=='.text': VT[base+4*k]=COL[w[k]]
# 全部 vftable 槽 → (表基, 槽号, 类名)
SLOT=collections.defaultdict(list)
for vt,cls in VT.items():
    j=0
    while sec_of(dwh(vt+4*j))=='.text':
        SLOT[dwh(vt+4*j)].append((vt,j,cls)); j+=1
print("COL",len(COL),"vftable",len(VT),"唯一槽目标",len(SLOT))

# ---- 真实 rel32 到达（e8/e9）----
def brute(tgt):
    out=[]; i=TEXT_RAW
    while True:
        j=DATA.find(b'\xe8',i)
        if j<0 or j>=TEXT_RAW+TEXT_RS: break
        if j+5<=len(DATA):
            rel=struct.unpack_from('<i',DATA,j+1)[0]
            callva=IMAGEBASE+next(s[1] for s in SECS if s[0]=='.text')+(j-TEXT_RAW)
            if (callva+5+rel)&0xffffffff==tgt: out.append(('e8',callva))
        i=j+1
    return out
FTGT=set()
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: FTGT.add(int(ops,16))
        except: pass

def report(tag,a,offs):
    print("\n===== %s @ %s ====="%(tag,hex(a)))
    st,prev=back(a); print("边界",hex(st) if st else None,"前驱",prev)
    body,end=fwd(st)
    print("函数体 [%s,%s) %d 条 结束 %s"%(hex(body[0][0]),hex(body[-1][0]+body[-1][1]),len(body),end))
    for ad,sz,mn,ops in body: print("   %08x  %-24s %s"%(ad,ops,mn))
    vts=[(hex(ad),hex(v),VT[v]) for ad,sz,mn,ops in body if mn=='mov' and ', 0x' in ops for v in [int(ops.split(', ')[1],16) if ops.split(', ')[1].startswith('0x') else -1] if v in VT]
    print("体内 vftable 安装:",vts if vts else "0")
    for off in offs:
        hits=[(hex(ad),mn,ops) for ad,sz,mn,ops in body if ('+ 0x%x]'%off) in ops or ('+0x%x]'%off) in ops or ('[esi + %d]'%off) in ops]
        print("  +0x%x 站点 %d"%(off,len(hits)),hits)
    print("vftable 槽成员:",[(hex(t[0]),t[1],t[2]) for t in SLOT.get(st,[])])
    b=brute(st)
    print("e8 rel32 真实到达 %d:"%len(b),[(m,hex(v)) for m,v in b])
    return st,body
for tag,a,offs in [('0x408080',0x408080,[0xa4,0xf3]),('0x4dc761',0x4dc761,[0x5d4,0x24,0xf2,0x530]),('0x7c91d0',0x7c91d0,[])]:
    report(tag,a,offs)
print("\n--- 0x7c91d0 入口字节 ---",byt(0x7c91d0,16).hex())
print("0x408080 槽成员:",[(hex(t[0]),t[1],t[2]) for t in SLOT.get(0x408080,[])])
print("0x4dc761 槽成员:",[(hex(t[0]),t[1],t[2]) for t in SLOT.get(0x4dc761,[])])
print("0x408080 e8 到达:",[(m,hex(v)) for m,v in brute(0x408080)])
print("0x4dc761 e8 到达:",[(m,hex(v)) for m,v in brute(0x4dc761)])
