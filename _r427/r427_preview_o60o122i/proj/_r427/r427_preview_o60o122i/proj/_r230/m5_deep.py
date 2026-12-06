# -*- coding: utf-8 -*-
"""R230 m5：0x4035f0 分配器体 + [reg+0xd4] vftable 安装面 + 0x4079c0/0x407a30/0x407a60 是否属任何 vftable 槽 + Stream 类名
订正 m4 E4：断言缺 &0xffffffff（detail 有）；m4 E3：0x4072d0 是 12B 自引用哨兵非 0x14 生产者"""
import sys, struct, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e].decode('latin1') if e>o else ''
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
NA=0;F=[]
def ck(n,c,d=''):
    global NA
    NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
print('=== T1 0x4035f0 分配器体 ===')
b=body(0x4035f0)
print('body %d 条 [%s,%s)'%(len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1])))
for ad,sz,mn,ops in b: print('   %s %-20s %s'%(hex(ad),mn,ops))
print('\n=== T2 0x4036c0 工厂 rel32 掩码核验（E4 订正） ===')
ck('T2-1 call 0x4035f0 @0x4036c9',(dwh(0x4036c9+1)+0x4036ce)&0xffffffff==0x4035f0,hex((dwh(0x4036c9+1)+0x4036ce)&0xffffffff))
ck('T2-2 call 0x402440 @0x4036d8',(dwh(0x4036d8+1)+0x4036dd)&0xffffffff==0x402440,hex((dwh(0x4036d8+1)+0x4036dd)&0xffffffff))
print('\n=== T3 三回调是否属任何 vftable 槽 ===')
for f in (0x4079c0,0x407a30,0x407a60):
    print(hex(f),'槽命中',[(hex(v),j,c) for v,j,c in SLOT.get(f,[])])
ck('T3-1 三回调均不在任何 vftable 槽',all(f not in SLOT for f in (0x4079c0,0x407a30,0x407a60)))
print('\n=== T4 mov dword [reg+0xd4], imm32 且 imm32 属 vftable ⇒ 该槽装 vftable 的类 ===')
hits=[]
for a,sz,mn,ops in INS:
    m=re.match(r'dword ptr \[(e[a-z]{2}) \+ 0xd4\], (0x[0-9a-f]+)$',ops)
    if mn=='mov' and m and int(m.group(2),16) in VT: hits.append((a,m.group(1),int(m.group(2),16),VT[int(m.group(2),16)]))
print('命中',len(hits),[(hex(a),r,hex(t),n) for a,r,t,n in hits])
print('\n=== T5 类名含 Stream 的全部 vftable ===')
st=[(hex(vt),cls) for vt,cls in VT.items() if 'Stream' in cls]
print('含 Stream 的类 vftable',len(st))
for vt,cls in sorted(st): print('  ',vt,cls)
print('\n=== T6 0x4079c0 读取的 [esi+0x38] 对象的两个方法 0x4091c0 / 0x409310 语义线索 ===')
for f in (0x409310,0x4091c0):
    bb=body(f)
    print(hex(f),len(bb),'首 6:',[(hex(x[0]),x[2],x[3]) for x in bb[:6]])
print('\n=== T7 0x407860 分配的 0x1b58 对象头部：rep stosd 清 0x3e dword = 0xf8 字节 ===')
ck('T7-1 0x407860 内 mov ecx,0x3e + rep stosd（清 0xf8 字节）',
   any(x[2]=='mov' and x[3]=='ecx, 0x3e' for x in body(0x407860)) and any(x[2]=='rep stosd' for x in body(0x407860)))
ck('T7-2 3e*4 = f8',0x3e*4==0xf8)
print('\n=== T8 0x84a248 是否是 Resource 尺寸表（0x1b58=7000） ===')
print('周边 dword:',[hex(dwh(0x84a230+4*i)) for i in range(12)])
print('\n汇总 %d 断言 %d FAIL'%(NA,len(F)),F)
