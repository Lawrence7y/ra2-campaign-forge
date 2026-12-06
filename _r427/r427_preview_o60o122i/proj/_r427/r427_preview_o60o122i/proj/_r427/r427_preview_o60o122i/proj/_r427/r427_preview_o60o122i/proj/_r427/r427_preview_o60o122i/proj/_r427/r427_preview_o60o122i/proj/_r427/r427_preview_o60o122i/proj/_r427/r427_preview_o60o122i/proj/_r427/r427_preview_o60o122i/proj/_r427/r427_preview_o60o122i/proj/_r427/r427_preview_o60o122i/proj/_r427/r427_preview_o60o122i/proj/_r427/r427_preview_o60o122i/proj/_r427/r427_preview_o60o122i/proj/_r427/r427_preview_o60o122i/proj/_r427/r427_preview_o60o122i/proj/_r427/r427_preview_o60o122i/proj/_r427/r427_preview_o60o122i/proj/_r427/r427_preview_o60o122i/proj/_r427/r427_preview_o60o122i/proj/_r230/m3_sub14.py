# -*- coding: utf-8 -*-
"""R230 m3：obj+0x14 子对象的生产者 0x4072d0/0x4036c0 分析 + 0x407a30 vs 0x407a60 逐字节差异定位 + 0x84a248 数据"""
import sys, struct, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
TR=[s for s in SECS if s[0]=='.text'][0]; TEXT_RVA=TR[1]; TEXT_RS=TR[4]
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
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e].decode('latin1') if e>o else ''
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
NA=0;F=[]
def ck(n,c,d=''):
    global NA
    NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
print('=== T1 0x407a30 vs 0x407a60 逐字节差异定位（订正 E1：rel32 call 位移必然不同） ===')
a1,a2=0x407a30,0x407a60; n=0x2e
diff=[i for i in range(n) if DATA[f2o(a1)+i]!=DATA[f2o(a2)+i]]
print('差异偏移',[hex(x) for x in diff],'值',[(hex(DATA[f2o(a1)+i]),hex(DATA[f2o(a2)+i])) for i in diff])
ck('T1-1 差异仅在 rel32 call 位移的 4 字节（0xe..0x11）内',diff==[0xe,0xf,0x10,0x11],diff)
ck('T1-2 其余 0x2a 字节完全一致',n-len(diff)==0x2a,n-len(diff))
ck('T1-3 两体 rel32 差值恰等于两址差 0x30',[DATA[f2o(a2)+i]-DATA[f2o(a1)+i] for i in diff]==[0x30]*4,
   [DATA[f2o(a2)+i]-DATA[f2o(a1)+i] for i in diff])
print('\n=== T2 0x4079c0 三槽 imm32 位置订正（E2：imm32 在 mov [reg+disp32],imm32 的 +6） ===')
ck('T2-1 0x407958 处 dword=0x4079c0',dwh(0x407958)==0x4079c0,hex(dwh(0x407958)))
ck('T2-2 0x407965 处 dword=0x407a30',dwh(0x407965)==0x407a30,hex(dwh(0x407965)))
ck('T2-3 0x407972 处 dword=0x407a60',dwh(0x407972)==0x407a60,hex(dwh(0x407972)))
print('\n=== T3 obj+0x14 生产者：0x4078b8 call 0x4072d0 → 0x4078ce mov [ebx+0x14],eax ===')
ck('T3-1 0x4078b8 call 0x4072d0 且 0x4078ce 才写 [ebx+0x14]',dwh(0x4078b8+1)+0x4078b8+5==0x4072d0,
   hex((dwh(0x4078b8+1)+0x4078b8+5)&0xffffffff))
b=body(0x4072d0)
print('0x4072d0 body %d 条 [%s,%s)'%(len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1])))
for ad,sz,mn,ops in b: print('   %s %-18s %s'%(hex(ad),mn,ops))
print('\n=== T4 0x4072d0 体内 vftable 安装 / 成员初始化 ===')
vi=[]
for ad,sz,mn,ops in b:
    m=re.match(r'dword ptr \[(e[a-z]{2}) \], (0x[0-9a-f]+)$',ops)
    if mn=='mov' and m and int(m.group(2),16) in VT: vi.append((ad,m.group(1),m.group(2),VT[int(m.group(2),16)]))
print('vftable 安装',[(hex(x[0]),x[1],x[2],x[3]) for x in vi])
ck('T4-1 0x4072d0 体内安装 vftable 至少 1 处',len(vi)>=1,len(vi))
if vi:
    print('  类名 =',vi[0][3])
print('\n=== T5 0x4036c0（0x4078c9 调用）首 20 条 ===')
b2=body(0x4036c0)
print('body %d 条'%len(b2))
for ad,sz,mn,ops in b2[:20]: print('   %s %-18s %s'%(hex(ad),mn,ops))
print('\n=== T6 0x84a248 数据上下文（0x1b58 另一出现） ===')
print('sec',sec_of(0x84a248),'前后 8 dword',[hex(dwh(0x84a248-16+4*i)) for i in range(8)])
print('附近字符串样本',repr(DATA[f2o(0x84a248)-32:f2o(0x84a248)+48]))
print('\n=== T7 0x4072d0 的其他调用点 ===')
print([hex(a) for a in sorted(ALIGNED.get(0x4072d0,[]))][:30], 'inc jmp', len(ALIGNED.get(0x4072d0,[])))
print('\n=== T8 0x407860 内 0x4078b8 前后 6 条（参数面） ===')
for ad,sz,mn,ops in body(0x407860):
    if 0x4078a8<=ad<=0x4078e0: print('   %s %-18s %s'%(hex(ad),mn,ops))
print('\n汇总 %d 断言 %d FAIL'%(NA,len(F)),F)
