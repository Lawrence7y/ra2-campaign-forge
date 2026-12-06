# -*- coding: utf-8 -*-
"""R230 m4：obj+0x14 子对象 = 0x4036c0 工厂产物（0x4035f0 分配 + 0x402440 构造）；定其类名与 vtable
订正 m3 的 E1（rel32 低字节差异）、E2（未 &0xffffffff）、E3（0x4072d0 是 12 字节自引用哨兵，非 0x14 生产者）"""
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
def insts(b):
    out=[]
    for ad,sz,mn,ops in b:
        m=re.match(r'dword ptr \[(e[a-z]{2}) \], (0x[0-9a-f]+)$',ops)
        if mn=='mov' and m and int(m.group(2),16) in VT: out.append((ad,m.group(1),int(m.group(2),16),VT[int(m.group(2),16)]))
    return out
print('=== T1 0x4035f0 = 分配器？ ===')
b=body(0x4035f0)
print('body %d 条 [%s,%s)'%(len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1])))
for ad,sz,mn,ops in b: print('   %s %-20s %s'%(hex(ad),mn,ops))
print('\n=== T2 0x402440 = obj+0x14 子对象的构造器？ ===')
b2=body(0x402440)
print('body %d 条 [%s,%s)'%(len(b2),hex(b2[0][0]),hex(b2[-1][0]+b2[-1][1])))
for ad,sz,mn,ops in b2[:60]: print('   %s %-20s %s'%(hex(ad),mn,ops))
vi2=insts(b2)
print('vftable 安装:',[(hex(a),r,hex(t),n) for a,r,t,n in vi2])
ck('T2-1 0x402440 体内安装 vftable >=1',len(vi2)>=1,[(hex(a),n) for a,r,t,n in vi2])
print('\n=== T3 0x4036c0 全量（工厂三段） ===')
b3=body(0x4036c0)
for ad,sz,mn,ops in b3: print('   %s %-20s %s'%(hex(ad),mn,ops))
ck('T3-1 call 序列 0x4035f0 → 0x402440',dwh(0x4036c9+1)+0x4036ce==0x4035f0 and dwh(0x4036d8+1)+0x4036dd==0x402440,
   (hex((dwh(0x4036c9+1)+0x4036ce)&0xffffffff),hex((dwh(0x4036d8+1)+0x4036dd)&0xffffffff)))
print('\n=== T4 三个回调 imm32 位置精确核验（E2 订正：imm32 = 指令首 + 6） ===')
for site,val in ((0x407958,0x4079c0),(0x407965,0x407a30),(0x407972,0x407a60)):
    print(hex(site),'前 12 字节',byt(site-6,12).hex(),'dword@site',hex(dwh(site)))
ck('T4-1 三处 imm32 = 0x4079c0/0x407a30/0x407a60',(dwh(0x407958),dwh(0x407965),dwh(0x407972))==(0x4079c0,0x407a30,0x407a60),
   (hex(dwh(0x407958)),hex(dwh(0x407965)),hex(dwh(0x407972))))
print('\n=== T5 0x407a30/0x407a60 单字节差异（E1 订正：rel32 只低字节变） ===')
d=[i for i in range(0x2e) if DATA[f2o(0x407a30)+i]!=DATA[f2o(0x407a60)+i]]
ck('T5-1 差异仅 0xe 一个字节（rel32 低字节）',d==[0xe],d)
rel1=dwh(0x407a3e); rel2=dwh(0x407a6e)
ck('T5-2 两 call 目标同为 0x4093b0',((rel1+0x407a42)&0xffffffff, (rel2+0x407a72)&0xffffffff)==(0x4093b0,0x4093b0),
   (hex((rel1+0x407a42)&0xffffffff),hex((rel2+0x407a72)&0xffffffff)))
ck('T5-3 除该字节外 0x2d 字节相同（=同源复制体）',len(d)==1,0x2e-len(d))
print('\n=== T6 obj+0x14 子对象在 0x407860 中的字段写入 ===')
for ad,sz,mn,ops in body(0x407860):
    if 0x4078ce<=ad<=0x4079c0 and re.search(r'\[e[a-z]{2} \+ (0x(b0|b8|bc|c0|0|4|8|10|14|90|94|9c|a0))\]',ops):
        print('   %s %-20s %s'%(hex(ad),mn,ops))
print('\n=== T7 0x407a30/0x407a60 调用面（间接 call [reg+0xb8/0xbc]）与已取得类的关联 ===')
for off in ('0xb0','0xb8','0xbc'):
    sites=[(a,ops) for a,sz,mn,ops in INS if mn=='call' and re.search(r'\[e[a-z]{2} \+ %s\]'%off,ops)]
    print(off,len(sites))
print('\n汇总 %d 断言 %d FAIL'%(NA,len(F)),F)
