# -*- coding: utf-8 -*-
"""R229 m12：0x408080 对象构造链定类 + 0x4dc760 两级链的同构站点普查"""
import sys, struct, collections, re
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
COL={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-4):
        if w[k] not in (0,1,2) or w[k+2]!=0: continue
        if sec_of(w[k+3])!='.data' or sec_of(w[k+4])!='.rdata': continue
        nm=cstr(w[k+3]+8,200)
        if nm.startswith('.?A') and nm.endswith('@@'): COL[base+4*k]=nm
VT={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-1):
        if w[k] in COL and sec_of(w[k+1])=='.text': VT[base+4*(k+1)]=COL[w[k]]
SLOT=collections.defaultdict(list)
for vt,cls in VT.items():
    j=0
    while sec_of(dwh(vt+4*j))=='.text':
        SLOT[dwh(vt+4*j)].append((vt,j,cls)); j+=1
CALLERS=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn=='call' and ops.startswith('0x'): CALLERS[int(ops,16)].append(a)
def show(lo,hi,label,n=200):
    print("\n--- %s [%s,%s) ---"%(label,hex(lo),hex(hi)))
    c=0
    for i in md.disasm(byt(lo,hi-lo),lo):
        print("   %08x  %-34s %s"%(i.address,i.op_str,i.mnemonic)); c+=1
        if c>=n: break
print("VT",len(VT),"SLOT",len(SLOT))
print("\n###### A 0x4072d0（0xf8 对象构造器，ecx=this）")
show(0x4072d0,0x4072e0,'0x4072d0',20)
print("  立即数 vftable:",[(hex(ad),hex(v),VT[v]) for ad,sz,mn,ops in INS[IDX[0x4072d0]:IDX[0x4072d0]+8] if mn=='mov' and ', 0x' in ops for v in [int(ops.split(', ')[1],16) if ops.split(', ')[1].startswith('0x') else -1] if v in VT])
print("  0x4072d0 槽成员:",[(hex(v),j,c) for v,j,c in SLOT.get(0x4072d0,[])])
print("\n###### A2 0x407860 调用者")
print("  0x407860 callers:",[hex(x) for x in CALLERS.get(0x407860,[])])
print("  0x4072d0 callers:",[hex(x) for x in CALLERS.get(0x4072d0,[])])
print("  0x408080 callers:",[hex(x) for x in CALLERS.get(0x408080,[])])
print("\n###### A3 0x75230a / 0x752af5 / 0x7522xx 的调用者（谁是 stream 名设置者）")
for f in (0x75230a,0x752af5,0x720590):
    print("  %s callers: %s"%(hex(f),[hex(x) for x in CALLERS.get(f,[])][:8]))
print("  0x752300..0x752310 字节:",byt(0x752300,0x18).hex())
print("\n###### B 0x4dc760 链：[r+0x5d4] -> [r+0x24] -> byte[r+0xf2] 同构站点普查")
pat=re.compile(r'\[(\w+)\s*\+\s*(0x[0-9a-f]+)\]')
# 找形如 mov r,[base+0x5d4] 紧接 mov r2,[r+0x24] 紧接 mov/... [+0xf2]
hits=[]
for x in range(len(INS)-4):
    a1,s1,m1,o1=INS[x]; a2,s2,m2,o2=INS[x+1]; a3,s3,m3,o3=INS[x+2]
    if m1=='mov' and o1.endswith('+ 0x5d4]') and m2=='mov' and '+ 0x24]' in o2 and '+ 0xf2]' in o3:
        hits.append((hex(a1),o1,o2,o3))
print("  三段连读命中:",len(hits))
for h in hits: print("   ",h)
print("\n###### B2 +0x5d4 读站点的目标偏移直方图（判断 +0x5d4 指向什么）")
c=collections.Counter()
for x in range(len(INS)-1):
    a,s,m,o=INS[x]
    if m=='mov' and '+ 0x5d4]' in o and o.split(',')[0].strip().endswith(']'):
        nxt=INS[x+1]
        mm=pat.search(nxt[3])
        c[(nxt[2],mm.group(2) if mm else nxt[3][:12])]+=1
print("  ",c.most_common(10))
print("\n###### C 0x42b420/0x42be20/0x42c290 的自身归属与 +0x21c/+0x530 用法")
for f in (0x42b420,0x42be20,0x42c290):
    print("  %s 槽成员 %s ; callers %s"%(hex(f),[(hex(v),j,cl) for v,j,cl in SLOT.get(f,[])],[hex(x) for x in CALLERS.get(f,[])][:6]))
print("\n  byte [+0xf2] 写入者（中间对象）:")
for a,sz,mn,ops in INS:
    if mn=='mov' and '+ 0xf2]' in ops and ops.split(',')[0].strip().endswith(']') and ('byte' in ops):
        print("    %08x %s %s"%(a,ops,mn))
