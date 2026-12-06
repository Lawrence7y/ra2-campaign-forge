# -*- coding: utf-8 -*-
"""R230 m1 侦察：0x4079c0/0x407a30/0x407a60 三回调 + obj+0x14 子对象 + 0x5d4/0x530 字段面"""
import sys, struct, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
TEXT_RVA=[s for s in SECS if s[0]=='.text'][0][1]; TR=[s for s in SECS if s[0]=='.text'][0]
code=DATA[TR[3]:TR[3]+TR[4]]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
print('INS',len(INS))
# 定尾 body
ALIGNED=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'): ALIGNED[int(ops,16)].append(a)
IDX={i[0]:k for k,i in enumerate(INS)}
def body(fa,maxt=2000):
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
for f in (0x4079c0,0x407a30,0x407a60):
    b=body(f)
    print('\n=== %s  %d 条 [%s,%s) 首字节 %s'%(hex(f),len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1]),byt(f,8).hex()))
    for ad,sz,mn,ops in b: print('  %s %-22s %s'%(hex(ad),mn,ops))
# 直接引用（imm32 出现）
print('\n=== imm32 引用面 ===')
for f in (0x4079c0,0x407a30,0x407a60):
    imm=struct.pack('<I',f); hits=[]
    i=TR[3]
    while True:
        j=DATA.find(imm,i)
        if j<0: break
        hits.append(IMAGEBASE+TEXT_RVA+(j-TR[3])); i=j+1
    print(hex(f),'imm32 命中',len(hits),[hex(x) for x in hits[:12]])
# 间接 call [reg+0xb0/b8/bc] 面
print('\n=== call dword [reg+0xb0/b8/bc] ===')
pat=re.compile(r'\[(e[a-z]{2}) \+ (0xb0|0xb8|0xbc)\]')
cnt=collections.Counter(); sites=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn=='call' and 'dword ptr [' in ops:
        m=pat.search(ops)
        if m: cnt[m.group(2)]+=1; sites[m.group(2)].append(a)
print(dict(cnt))
for k,v in sites.items(): print(k,'前 20 址',[hex(x) for x in v[:20]])
# +0x14 面（对象基址，排除 esp）
print('\n=== [reg+0x14] 读写面（基址非 esp） ===')
r14=[];w14=[]
for a,sz,mn,ops in INS:
    m=re.search(r'(dword ptr |byte ptr )?\[(e[a-z]{2}) \+ 0x14\]',ops)
    if not m or m.group(2)=='esp': continue
    if mn=='mov':
        dst,src=(ops.split(', ')+[''])[:2]
        if dst.startswith('[') or dst.startswith('dword ptr [') or dst.startswith('byte ptr ['): w14.append((a,mn,ops))
        else: r14.append((a,mn,ops))
print('读',len(r14),'写',len(w14))
print('写样本',[(hex(a),o) for a,m,o in w14[:20]])
# 0x5d4 / 0x530 面
for off in ('0x5d4','0x530'):
    c=collections.Counter()
    for a,sz,mn,ops in INS:
        if mn=='mov' or mn.startswith('f'):
            if re.search(r'\+ %s\]'%off,ops):
                m=re.search(r'\[(e[a-z]{2}) \+ %s\]'%off,ops)
                if m: c[m.group(1)]+=1
    print(off,dict(c))
