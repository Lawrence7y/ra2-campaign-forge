# -*- coding: utf-8 -*-
"""R230 m2：0x1b58 尺寸类定位 + 0x407a30/0x407a60 同体核验 + 0x5d4/0x530 vftable 安装面"""
import sys, struct, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
TR=[s for s in SECS if s[0]=='.text'][0]; TEXT_RVA=TR[1]
code=DATA[TR[3]:TR[3]+TR[4]]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
ALIGNED=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'): ALIGNED[int(ops,16)].append(a)
def body(fa,maxt=3000):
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
# COL / VT 重建（同 m23）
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
print('COL',len(COL),'VT',len(VT))
NA=0;F=[]
def ck(n,c,d=''):
    global NA
    NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
print('\n===== T1 0x407a30 与 0x407a60 是否字节同体 =====')
b1=byt(0x407a30,0x2e); b2=byt(0x407a60,0x2e)
ck('T1-1 两函数体 0x2e 字节完全相同（逐字节）',b1==b2,[hex(x) for x in range(0x2e) if b1[x]!=b2[x]])
ck('T1-2 两处 imm32 引用各 1 处：0x407958→0x4079c0 / 0x407965→0x407a30 / 0x407972→0x407a60',
   struct.unpack_from('<I',DATA,f2o(0x407958+1))[0]==0x4079c0 and struct.unpack_from('<I',DATA,f2o(0x407965+1))[0]==0x407a30
   and struct.unpack_from('<I',DATA,f2o(0x407972+1))[0]==0x407a60)
print('\n===== T2 0x407860 体内 obj+0x14 子对象来源 =====')
b8=body(0x407860)
for ad,sz,mn,ops in b8:
    if '0x14]' in ops or mn in ('call',) or 'vftable' in ops: print('  %s %-20s %s'%(hex(ad),mn,ops))
print('\n===== T3 push 0x1b58 + call 分配器 全量 =====')
res=[]
for a,sz,mn,ops in INS:
    if mn=='push' and ops=='0x1b58':
        nxt=[x for x in INS[IDX[a]+1:IDX[a]+4] if x[2]=='call']
        res.append((a,nxt[0][3] if nxt else None))
print('命中',len(res),[(hex(a),c) for a,c in res])
ck('T3-1 0x1b58 push 站点唯一且紧跟 call 0x7c8e17',len(res)==1 and res[0][0]==0x40789c and res[0][1]=='0x7c8e17',res)
print('\n===== T4 [reg+0x5d4] / [reg+0x530] 写站点与其宿主函数的 vftable 安装 =====')
def enclosing(a):
    # 向前找最近的可疑函数入口：用 ALIGNED(push 之前) 太弱，改用已有 .text 内 push ebp/mov 等——此处直接返回该地址所属 0x407860 之类不可行，
    # 改用「往前 0x400 字节内最近一条 call 目标或 ret 后无 nop」的信号：此处用简单法：返回最近一条 ret 之后对齐的地址
    k=IDX[a]
    for j in range(k,max(k-600,0),-1):
        if INS[j][2].startswith('ret'):
            return INS[j+1][0] if j+1<len(INS) else None
    return None
def vtinstall(fa):
    b=body(fa); out=[]
    for ad,sz,mn,ops in b:
        m=re.match(r'dword ptr \[(e[a-z]{2}) \], (0x[0-9a-f]+)$',ops)
        if mn=='mov' and m and int(m.group(2),16) in VT:
            out.append((ad,m.group(1),VT[int(m.group(2),16)],m.group(2)))
    return out
for off in ('0x5d4','0x530'):
    ws=[(a,ops) for a,sz,mn,ops in INS if mn=='mov' and re.match(r'(dword ptr |byte ptr )?\[e[a-z]{2} \+ %s\], '%off,ops)]
    print(off,'写站点',len(ws))
    for a,ops in ws[:14]:
        e=enclosing(a); vi=vtinstall(e) if e else []
        print('   %s  %-40s encl=%s vt=%s'%(hex(a),ops,hex(e) if e else None,[(hex(x[0]),x[2].split('@')[0] if x[2] else '') for x in vi[:3]]))
print('\n===== T5 imm32 0x1b58 在其他形态（mov/cmp）=====')
imm=struct.pack('<I',0x1b58); hits=[]
i=TR[3]
while True:
    j=DATA.find(imm,i)
    if j<0: break
    hits.append(IMAGEBASE+TEXT_RVA+(j-TR[3])); i=j+1
print('0x1b58 全 .text imm32 出现',len(hits),[hex(x) for x in hits[:20]])
print('\n===== T6 0x4093b0 / 0x4091c0 / 0x409310 首 12 条 =====')
for f in (0x4093b0,0x4091c0,0x409310):
    b=body(f)
    print('%s %d 条'%(hex(f),len(b)))
    for ad,sz,mn,ops in b[:12]: print('   %s %-16s %s'%(hex(ad),mn,ops))
print('\n汇总 %d 断言 %d FAIL'%(NA,len(F)),F)
