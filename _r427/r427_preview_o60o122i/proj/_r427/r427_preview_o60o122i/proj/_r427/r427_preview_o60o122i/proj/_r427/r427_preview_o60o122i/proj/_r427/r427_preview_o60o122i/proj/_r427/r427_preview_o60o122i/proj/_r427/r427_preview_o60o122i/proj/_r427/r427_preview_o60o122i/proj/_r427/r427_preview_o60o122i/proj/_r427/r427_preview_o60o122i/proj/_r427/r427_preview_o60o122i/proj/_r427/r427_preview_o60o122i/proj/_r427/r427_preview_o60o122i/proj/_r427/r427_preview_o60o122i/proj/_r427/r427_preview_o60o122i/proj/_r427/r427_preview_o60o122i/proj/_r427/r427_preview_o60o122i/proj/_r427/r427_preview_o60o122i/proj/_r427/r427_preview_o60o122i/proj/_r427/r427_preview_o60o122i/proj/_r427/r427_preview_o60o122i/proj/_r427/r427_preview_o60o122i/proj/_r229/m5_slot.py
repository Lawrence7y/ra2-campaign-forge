# -*- coding: utf-8 -*-
"""R229 m5：两站点的类归属定案（vftable 槽成员 + 调用者函数 + ecx 来源）"""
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
IDX={i[0]:k for k,i in enumerate(INS)}
TR=next(s for s in SECS if s[0]=='.text'); TEXT_RVA=TR[1]; TEXT_RAW=TR[3]; TEXT_RS=TR[4]
COL={}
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
        if w[k] in COL and sec_of(w[k+1])=='.text':
            VT[base+4*(k+1)]=COL[w[k]]
SLOT=collections.defaultdict(list)
for vt,cls in VT.items():
    j=0
    while sec_of(dwh(vt+4*j))=='.text':
        SLOT[dwh(vt+4*j)].append((vt,j,cls)); j+=1
def owner(a):
    k=IDX.get(a)
    if k is None: return None
    for x in range(k,-1,-1):
        ad,sz,mn,ops=INS[x]
        if mn.startswith('ret') or mn=='int3':
            y=x+1
            while y<len(INS) and INS[y][2]=='nop': y+=1
            return INS[y][0]
    return None
def brute(tgt):
    out=[]; i=TEXT_RAW
    while True:
        j=DATA.find(b'\xe8',i)
        if j<0 or j>=TEXT_RAW+TEXT_RS: break
        rel=struct.unpack_from('<i',DATA,j+1)[0]
        va=IMAGEBASE+TEXT_RVA+(j-TEXT_RAW)
        if (va+5+rel)&0xffffffff==tgt: out.append(va)
        i=j+1
    return out
def show(lo,hi,label):
    print("\n--- %s [%s,%s) ---"%(label,hex(lo),hex(hi)))
    for i in md.disasm(byt(lo,hi-lo),lo):
        print("   %08x  %-30s %s"%(i.address,i.op_str,i.mnemonic))
def body(fa,maxt=400):
    k=IDX.get(fa); out=[]
    while k is not None and k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]; out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            y=k+1
            while y<len(INS) and INS[y][2]=='nop': y+=1
            return out,'END@%s'%(hex(INS[y][0]) if y<len(INS) else 'EOF')
        k+=1
    return out,'MAXT'
print("VT",len(VT),"SLOT",len(SLOT))
for t in (0x4dc760,0x408080,0x7c91d0):
    print("SLOT[%s] ="%hex(t),[(hex(v),j,c) for v,j,c in SLOT.get(t,[])])
print("\n===== A 0x4dc760 完整体 =====")
show(0x4dc760,0x4dc784,'0x4dc760')
print("e8 到达 0x4dc760:",[hex(c) for c in brute(0x4dc760)])
# 0x4dc77e 起第二条路径
show(0x4dc77e,0x4dc786,'0x4dc77e 分支')
print("\n===== B 0x408080 三调用者 =====")
for fa in (0x720590,0x75230a,0x752af5):
    b,e=body(fa,400)
    print("\n-- caller fn %s .. %s (%d 条) end=%s"%(hex(fa),hex(b[-1][0]),len(b),e))
    # ecx 来源附近
    for ad,sz,mn,ops in b:
        if ', 0x' in ops and mn=='mov' and ', ecx' not in ops and ops.split(', ')[0].strip().startswith(('dword ptr','[')) is False:
            pass
    # 打印全部 mov ...,0x 常量（找 vftable）
    for ad,sz,mn,ops in b:
        if mn=='mov' and ', 0x' in ops:
            print("    %08x  mov %s"%(ad,ops))
