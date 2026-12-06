# -*- coding: utf-8 -*-
"""R230 m10：0x4036c0 / 0x402440 / 0x4035f0 的全部调用者 + 每个调用者所属类的 vftable 安装（反推 obj+0x14 类）"""
import sys, struct, re, collections, pefile
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
TR=[s for s in SECS if s[0]=='.text'][0]; TEXT_RVA=TR[1]; TEXT_RS=TR[4]
code=DATA[TR[3]:TR[3]+TR[4]]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
ALIGNED=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'): ALIGNED[int(ops,16)].append(a)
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
def brute(tgt):
    out=[]; i=TR[3]
    while True:
        j=DATA.find(b'\xe8',i)
        if j<0 or j>=TR[3]+TR[4]: break
        rel=struct.unpack_from('<i',DATA,j+1)[0]
        va=IMAGEBASE+TEXT_RVA+(j-TR[3])
        if (va+5+rel)&0xffffffff==tgt: out.append(va)
        i=j+1
    return out
def enclosing_function(a):
    """向前找函数起点：最近一条 ret(+其后续 nop/cc 之后) 或最近一条 call 目标被 ALIGNED 收录的地址后再往前推"""
    k=IDX[a]
    for j in range(k,max(k-2500,0),-1):
        mn=INS[j][2]
        if mn.startswith('ret'):
            nxt=INS[j+1]
            if nxt[2]=='nop' or DATA[f2o(nxt[0]):f2o(nxt[0])+1]==b'\xcc':
                return nxt[0]
            return nxt[0]
    return None
def vt_of_func(fa,span=800):
    """函数体内任意 mov [reg],imm32(vftable) 的类名"""
    k=IDX.get(fa); out=[]
    if k is None: return out
    n=0
    while k+n<len(INS) and n<span:
        ad,sz,mn,ops=INS[k+n]
        m=re.match(r'dword ptr \[(e[a-z]{2}) \], (0x[0-9a-f]+)$',ops)
        if mn=='mov' and m and int(m.group(2),16) in VT: out.append((ad,m.group(1),VT[int(m.group(2),16)]))
        if mn.startswith('ret') and n>4:
            nxt=INS[k+n+1] if k+n+1<len(INS) else None
            if nxt and (nxt[2]=='nop' or DATA[f2o(nxt[0]):f2o(nxt[0])+1]==b'\xcc'): break
        n+=1
    return out
print('=== T1 三函数调用面 ===')
for tgt in (0x4036c0,0x402440,0x4035f0):
    b=brute(tgt)
    print('%s e8 暴力 %d 处: %s'%(hex(tgt),len(b),[hex(x) for x in b]))
    print('   对齐口径 %d 处: %s'%(len(ALIGNED.get(tgt,[])),[hex(x) for x in ALIGNED.get(tgt,[])]))
print('\n=== T2 0x4036c0 每调用点的：所属函数起点 / 函数内 vftable 安装 / 结果落点 ===')
rows=[]
for site in brute(0x4036c0):
    fa=enclosing_function(site)
    vt=vt_of_func(fa) if fa else []
    nxt=[(hex(x[0]),x[2],x[3]) for x in INS[IDX[site]+1:IDX[site]+8] if x[2]=='mov' and x[3].startswith('dword ptr [')]
    rows.append((site,fa,vt,nxt))
    print(' %s func=%s vt=%s 后随 mov 写=%s'%(hex(site),hex(fa) if fa else None,[(hex(a),r,c) for a,r,c in vt[:2]],nxt[:3]))
print('\n=== T3 0x402440 每调用点所属函数的 vftable 安装 ===')
for site in brute(0x402440):
    fa=enclosing_function(site); vt=vt_of_func(fa) if fa else []
    print(' %s func=%s vt=%s'%(hex(site),hex(fa) if fa else None,[(hex(a),r,c) for a,r,c in vt[:2]]))
print('\n=== T4 IAT 关键槽 ===')
pe=pefile.PE('ra2bench/gamemd.exe', fast_load=False)
IAT={}
for e in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):
    for imp in e.imports:
        if imp.address: IAT[imp.address]=imp.name.decode() if imp.name else (e.dll.decode()+f'#ord{imp.ordinal}')
for a in (0x7e1530,0x7e1760,0x7e1764,0x7e11d4,0x7e11e8,0x7e11ec,0x7e11e0,0x7e11e4):
    print('  %s -> %s'%(hex(a),IAT.get(a,'<非IAT>')))
ck('T4-1 IAT 372 条',len(IAT)==372,len(IAT))
print('\n=== T5 0x402440 与 0x4036c0 是否被 vftable 类 ctor 使用（正控：找至少 1 处同函数内 vftable 安装） ===')
n=0
for site in brute(0x4036c0)+brute(0x402440):
    fa=enclosing_function(site)
    if fa:
        vt=vt_of_func(fa)
        if vt: n+=1
print('带 vftable 安装的调用者数量',n)
ck('T5-1 存在带 vftable 安装的调用者（说明该工厂被具名类 ctor 使用）',n>=1,n)
print('\n汇总 %d 断言 %d FAIL'%(NA,len(F)),F)
