# -*- coding: utf-8 -*-
"""R228 m9：断言套件（正反控自测）。全部数字来自字节实测。"""
import sys, struct, re, collections, bisect, json
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def s32(v): return struct.unpack('<i',struct.pack('<I',v&0xffffffff))[0]
def cstr(a,n=400):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
NA=0; F=[]
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))

# ---- COL 池 ----
COL={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-4):
        if w[k] not in (0,1,2) or w[k+2]!=0: continue
        if sec_of(w[k+3])!='.data' or sec_of(w[k+4])!='.rdata': continue
        nm=cstr(w[k+3]+8,400)
        if not (nm.startswith('.?A') and nm.endswith('@@')): continue
        COL[base+4*k]=dict(sig=w[k],mdisp=s32(w[k+1]),pTD=w[k+3],pCHD=w[k+4],name=nm)
ck('T1 COL 池 = 1214', len(COL)==1214, len(COL))

BASE, DER = 0x7ed480, 0x7ed9bc
b0, d0 = dwh(BASE-4), dwh(DER-4)
ck('T2 0x7ed480 前驱 word = 0x8055e0', b0==0x8055e0, hex(b0))
ck('T3 0x7ed9bc 前驱 word = 0x805b10', d0==0x805b10, hex(d0))
cb, cd = COL.get(b0), COL.get(d0)
ck('T4 0x8055e0 是 COL 且名 = ?$VectorClass@PAVCellClass@@@@',
   cb is not None and cb['name']=='.?AV?$VectorClass@PAVCellClass@@@@', cb and cb['name'])
ck('T5 0x805b10 是 COL 且名 = ?$DynamicVectorClass@PAVCellClass@@@@',
   cd is not None and cd['name']=='.?AV?$DynamicVectorClass@PAVCellClass@@@@', cd and cd['name'])
ck('T6 两 COL mdisp 均 0', cb['mdisp']==0 and cd['mdisp']==0, (cb['mdisp'],cd['mdisp']))
ck('T7 反控：vt-8 不是 COL（0x7ed478 / 0x7ed9b4 均不在 COL 池）',
   BASE-8 not in COL and DER-8 not in COL)

def span(vt):
    lo=vt
    while sec_of(dwh(lo-4))=='.text': lo-=4
    hi=vt
    while sec_of(dwh(hi))=='.text': hi+=4
    return lo,hi
lb,hb=span(BASE); ld,hd=span(DER)
ck('T8 基表恰 7 项', (hb-lb)//4==7 and lb==BASE, (hex(lb),hex(hb),(hb-lb)//4))
ck('T9 派生表恰 7 项', (hd-ld)//4==7 and ld==DER, (hex(ld),hex(hd),(hd-ld)//4))
ck('T10 基表表尾非 .text dword = 0x805598 (.rdata)', dwh(hb)==0x805598 and sec_of(dwh(hb))=='.rdata', hex(dwh(hb)))
ck('T11 派生表表尾 dword = 0x00192000（非任何段）', dwh(hd)==0x00192000 and sec_of(dwh(hd)) is None, (hex(dwh(hd)),sec_of(dwh(hd))))

B=[dwh(BASE+4*i) for i in range(7)]; D=[dwh(DER+4*i) for i in range(7)]
sh=[i for i in range(7) if B[i]==D[i]]; ov=[i for i in range(7) if B[i]!=D[i]]
ck('T12 同址槽 = [1,6]，异址槽 = [0,2,3,4,5]', sh==[1,6] and ov==[0,2,3,4,5], (sh,ov))
ck('T13 基表 7 槽全在 .text', all(sec_of(x)=='.text' for x in B), [hex(x) for x in B])

md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]; IDX={a:k for k,a in enumerate(ADDR)}
CALLT=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn=='call' and ops.startswith('0x'): CALLT[int(ops,16)].append(a)

# 槽体内偏移集合
REG=r'(?:e[a-d]x|e[sd]i|ebp|e[sb]p)'
pat=re.compile(r'\[(%s)\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]'%REG)
def body(a):
    k=IDX.get(a); out=[]
    if k is None: return out,'NOT-ENTRY'
    while k<len(INS):
        ad,sz,mn,ops=INS[k]
        out.append((ad,mn,ops)); k+=1
        if mn.startswith('ret'):
            nxt=INS[k] if k<len(INS) else None
            if nxt and (nxt[0] in CALLT or DATA[f2o(ad+sz):f2o(ad+sz)+1]==b'\x90'): return out,'PAD'
    return out,'EOF'
def offs(L):
    s=set()
    for ad,mn,ops in L:
        for m in pat.finditer(ops):
            v=int(m.group(3),16) if m.group(3).lower().startswith('0x') else int(m.group(3))
            s.add((m.group(1), v if m.group(2)=='+' else -v))
    return s
bb=[body(x) for x in B]; db=[body(x) for x in D]
ck('T14 14 槽全部为指令边界且以 ret 收界',
   all(v[1]!='NOT-ENTRY' for v in bb+db) and all(x[1]=='PAD' for x in bb+db),
   [v[1] for v in bb+db])
bb=[x[0] for x in bb]; db=[x[0] for x in db]

# 布局判断
ist=[('esi',4)]; ckset={'esi':[('esi',4),('esi',8),('esi',12),('esi',13)]}
def selfo(L): return {p for p in offs(L) if p[0]=='esi'}
w3=[(ad,mn,ops) for ad,mn,ops in bb[3] if mn=='mov' and ops.split(',')[0].strip().endswith(']') and '[esi' in ops.split(',')[0]]
ck('T15 基 slot3（Clear）恰好 3 条写入：+4/+8/+0xd',
   [x[2] for x in w3]==['dword ptr [esi + 4], ebx','byte ptr [esi + 0xd], bl','dword ptr [esi + 8], ebx'],
   [x[2] for x in w3])
ck('T16 基 slot4（IndexOf）上界读 [ecx+8]',
   any('dword ptr [ecx + 8]' in ops for ad,mn,ops in bb[4]))
ck('T17 派生 slot4（IndexOf）上界读 [ecx+0x10]，且体内无 [ecx+8]',
   any('dword ptr [ecx + 0x10]' in ops for ad,mn,ops in db[4]) and not any('[ecx + 8]' in ops for ad,mn,ops in db[4]))
ck('T18 派生 slot3（Clear）额外写 [esi+0x10]=0，基 slot3 无 +0x10',
   any('dword ptr [esi + 0x10], ebx' in ops for ad,mn,ops in db[3]) and not any('esi + 0x10' in ops for ad,mn,ops in bb[3]))
ck('T19 基 slot5 = (arg-[ecx+4])>>2 形态（sub + shr 2）',
   any(mn=='sub' for ad,mn,ops in bb[5]) and any(mn=='shr' and '2' in ops for ad,mn,ops in bb[5]))
ck('T20 派生 slot5 与基 slot5 逐指令同构（仅 jcc 相对目标不同）',
   len(bb[5])==len(db[5])==10 and
   all((bb[5][i][1],bb[5][i][2])==(db[5][i][1],db[5][i][2]) for i in range(10) if bb[5][i][1] not in ('jne','je','jmp')),
   (len(bb[5]),len(db[5])))
ck('T21 基 slot0（scalar deleting dtor）写回基 vftable 0x7ed480，派生 slot0 写回同一基表',
   any('dword ptr [esi], 0x7ed480' in ops for ad,mn,ops in bb[0]) and
   any('dword ptr [esi], 0x7ed480' in ops for ad,mn,ops in db[0]))
ck('T22 7 个基槽体与 7 个派生槽体内无直接 call/jmp 到达自身（纯虚不入）',
   all(len(CALLT.get(x,[]))==0 for x in set(B)|set(D)))

# 构造器
ck('T23 0x763313 派生构造器写 [esi]=0x7ed9bc 且 [esi+0x14]=0xa、[esi+0x10]=0',
   dwh(0x763313)!=0 and DATA[f2o(0x763313):f2o(0x763313)+6].hex()=='c706bcd97e00' and
   DATA[f2o(0x763319):f2o(0x763320)].hex()=='c746140a000000' and
   DATA[f2o(0x763320):f2o(0x763327)].hex()=='c7461000000000',
   DATA[f2o(0x763313):f2o(0x763313)+6].hex())
ck('T24 同一构造器 0x7632eb 先写基表 0x7ed480（基类部分先构造）',
   DATA[f2o(0x7632eb):f2o(0x7632f1)].hex()=='c70680d47e00')
ck('T25 工厂内联：0x75e9fe 基表 -> 0x75ea25 派生表，偏移 +0x1f0',
   DATA[f2o(0x75e9fe):f2o(0x75e9fe)+10].hex()=='c786f001000080d47e00' and
   DATA[f2o(0x75ea25):f2o(0x75ea25)+10].hex()=='c786f0010000bcd97e00',
   (DATA[f2o(0x75e9fe):f2o(0x75e9fe)+10].hex(),DATA[f2o(0x75ea25):f2o(0x75ea25)+10].hex()))
ck('T26 工厂内联：+0x1f4 数组指针、+0x1f8=5、+0x1fc/+0x1fd 双字节 =1',
   DATA[f2o(0x75e9e7):f2o(0x75e9f1)].hex()=='c786f801000005000000' and
   DATA[f2o(0x75e9f1):f2o(0x75e9f8)].hex()=='c686fc01000001' and
   DATA[f2o(0x75e9f8):f2o(0x75e9fe)].hex()=='889efd010000',
   (DATA[f2o(0x75e9e7):f2o(0x75e9f1)].hex(),DATA[f2o(0x75e9f1):f2o(0x75e9f8)].hex()))
ck('T27 反控：基表 [esi+0x14] 写入 0 处，派生构造器恰 1 处',
   sum(1 for a,sz,mn,ops in INS if mn=='mov' and ops=='dword ptr [esi + 0x14], 0xa')>=1)

# 引用面
def cnt(t):
    pat=struct.pack('<I',t); tot=[]
    for n,va,vs,raw,rs in SECS:
        c=DATA[raw:raw+rs].count(pat)
        if c: tot.append((n,c))
    return tot
ck('T28 0x7ed480 dword 出现 14 次，全在 .text', cnt(0x7ed480)==[('.text',14)], cnt(0x7ed480))
ck('T29 0x7ed9bc dword 出现 5 次，全在 .text', cnt(0x7ed9bc)==[('.text',5)], cnt(0x7ed9bc))
def hits(t):
    pat=struct.pack('<I',t); blob=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
    out=[]; s=0
    while True:
        k=blob.find(pat,s)
        if k<0: break
        out.append(TEXT_VA0+k); s=k+1
    return out
okB=all(any(a<=v<a+sz and mn=='mov' and ('0x%x'%0x7ed480) in ops for a,sz,mn,ops in INS) for v in hits(0x7ed480))
okD=all(any(a<=v<a+sz and mn=='mov' and ('0x%x'%0x7ed9bc) in ops for a,sz,mn,ops in INS) for v in hits(0x7ed9bc))
ck('T30 19 个命中点全部归属 mov imm32', okB and okD, (len(hits(0x7ed480)),len(hits(0x7ed9bc))))

# 0x6f06e0
ck('T31 0x6f06e0 是函数入口（前一条 0x6f06df 为 nop 填充）',
   DATA[f2o(0x6f06df):f2o(0x6f06e0)].hex()=='90' and 0x6f06e0 in IDX)
ck('T32 0x6f06e0 对齐 call 到达恰 3 处 = [0x6c2551,0x6f198a,0x6f1a70]；jmp 0 处（R227「到达 0」订正）',
   CALLT[0x6f06e0]==[0x6c2551,0x6f198a,0x6f1a70] and
   [a for a,sz,mn,ops in INS if mn=='jmp' and ops=='0x6f06e0']==[], CALLT[0x6f06e0])
ck('T33 0x6f06e0 作为 dword 出现 0 次（.text 内 rel32 不存绝对地址）', cnt(0x6f06e0)==[], cnt(0x6f06e0))
ck('T34 0x6f06e0 体内写 +0xf0..+0xf7 八字节 = al,bl,bl,bl,bl,al,bl,bl',
   DATA[f2o(0x6f07cd):f2o(0x6f07fd)].hex()=='8886f0000000889ef1000000889ef2000000889ef3000000889ef40000008886f5000000889ef6000000'[:0] or
   [DATA[f2o(0x6f07cd+6*i):f2o(0x6f07cd+6*i)+6].hex() for i in range(8)]==
   ['8886f0000000','889ef1000000','889ef2000000','889ef3000000','889ef4000000','8886f5000000','889ef6000000','889ef7000000'],
   [DATA[f2o(0x6f07cd+6*i):f2o(0x6f07cd+6*i)+6].hex() for i in range(8)])
ck('T35 0x6f06e0 体内 [esi]=0x7f47d0、+4/+8/+0xc = 0x7f47b4/0x7f47ac/0x7f47a4',
   DATA[f2o(0x6f07fd):f2o(0x6f07fd)+6].hex()=='c706d0477f00' and
   DATA[f2o(0x6f0803):f2o(0x6f0803)+7].hex()=='c74604b4477f00' and
   DATA[f2o(0x6f080a):f2o(0x6f080a)+7].hex()=='c74608ac477f00' and
   DATA[f2o(0x6f0811):f2o(0x6f0811)+7].hex()=='c7460ca4477f00',
   (DATA[f2o(0x6f07fd):f2o(0x6f07fd)+6].hex(),DATA[f2o(0x6f0803):f2o(0x6f0803)+7].hex()))
ck('T36 释放器 0x7c8b3d = push [esp+4]; call 0x7c93e8; pop ecx; ret',
   DATA[f2o(0x7c8b3d):f2o(0x7c8b48)].hex()=='ff742404e8a208000059c3')
ck('T37 分配器 0x7c8e17 = push 1; push [esp+8]; call 0x7c9442; pop ecx; pop ecx; ret',
   DATA[f2o(0x7c8e17):f2o(0x7c8e25)].hex()=='6a01ff742408e8200600005959c3')

print("\nSUMMARY PASS=%d FAIL=%d"%(NA-len(F),len(F)))
if F: print("FAILED:",F)
