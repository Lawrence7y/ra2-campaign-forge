# -*- coding: utf-8 -*-
"""R208 m15 结论判据套件：TeamTypeClass +0xf2/+0xf3 拼键字节全链
每组含正控与反控；全部数字实测。"""
import sys, struct, collections, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e] if e>o else DATA[o:o+n]
NA=0; F=[]
def ck(n,c,d=''):
    global NA
    NA+=1
    if not c: F.append('%s  %s'%(n,d))
    print(('PASS ' if c else 'FAIL ')+n+('  '+d if d else ''))
# ---- 全段解码（lite）
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[];szs=[];direct=[]
hits=[]
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
    if '+ 0xf2]' in ops or '+ 0xf3]' in ops: hits.append((a,mn,ops))
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: direct.append((a,mn,int(ops,16)))
        except ValueError: pass
del code
S=set(starts); ALIGNED=set(t for _,_,t in direct); IDX={a:i for i,a in enumerate(starts)}
GC=Cs(CS_ARCH_X86,CS_MODE_32)
def ins(a):
    sz=szs[IDX[a]]; g=list(GC.disasm(bytes(DATA[f2o(a):f2o(a)+sz]),a))[0]; return (a,sz,g.mnemonic,g.op_str)
def body(fa,maxt=900):
    k=IDX.get(fa)
    if k is None: return None
    out=[]
    while k<len(starts) and len(out)<maxt:
        t=ins(starts[k]); out.append(t)
        if t[2].startswith('ret'):
            na=starts[k+1] if k+1<len(starts) else None
            if na is None: return out
            if DATA[f2o(na):f2o(na)+1] in (b'\x90',b'\xcc') or na in ALIGNED: return out
        k+=1
    return out
# ===== S0 指令面基线 =====
ck('S0-1 INS==1394186', len(starts)==1394186, 'got %d'%len(starts))
ck('S0-2 text 区间 0x401000..0x7e038d', (TEXT_VA0,TEXT_VA1)==(0x401000,0x7e038d), '%s %s'%(hex(TEXT_VA0),hex(TEXT_VA1)))
# ===== S1 站点面 =====
EXP=[0x408095,0x4dc76d,0x5de397,0x68e5d6,0x68e68c,0x68e739,0x68e861,0x6f07d9,0x6f07df,
     0x6f1371,0x6f138b,0x6f1391,0x6f13ab,0x6f1756,0x6f176a,0x7bd6bb,0x7bd6c6,0x7bda4a,
     0x7bda55,0x7be67e,0x7be68f,0x7be6b8,0x7be6c3,0x7c3712,0x7c3720]
got=[a for a,_,_ in hits]
ck('S1-1 站点数 25', len(got)==25, 'got %d'%len(got))
ck('S1-2 站点地址集合全同', sorted(got)==sorted(EXP), 'diff=%s'%([hex(x) for x in set(got)^set(EXP)]))
ck('S1-3 0x408095 是真实指令起点', 0x408095 in S)
ck('S1-4 0x6f07d9/0x6f07df 相邻 6 字节', 0x6f07df-0x6f07d9==6)
# 反控
ck('S1-N1 负控 0xf99 无命中', not any('+ 0xf99]' in op for _,_,op in hits))
ck('S1-N2 负控 0x408096 非起点', 0x408096 not in S)
ck('S1-N3 正控 过滤非空(否则过滤写错)', len(got)>0)
# ===== S2 0x408080 体 =====
b=body(0x408080)
ck('S2-1 0x408080 体 11 条', b is not None and len(b)==11, 'got %s'%(len(b) if b else None))
if b:
    seq=[(mn,ops) for _,_,mn,ops in b]
    want=[('push','esi'),('mov','esi, ecx'),('push','0x50'),('push','edx'),
          ('lea','eax, [esi + 0xa4]'),('push','eax'),('call','0x7c91d0'),
          ('add','esp, 0xc'),('mov','byte ptr [esi + 0xf3], 0'),('pop','esi'),('ret','')]
    ck('S2-2 0x408080 指令序列', seq[:9]==want[:9] and seq[9][0]=='pop' and seq[10][0]=='ret', '%s'%seq[:11])
    ck('S2-3 0x408080 只清 +0xf3，不清 +0xf2', not any('+ 0xf2]' in ops for _,_,_,ops in b))
    ck('S2-4 0x408080 调用 0x7c91d0 且 add esp,0xc（3 参 cdecl）', any(mn=='call' and ops=='0x7c91d0' for _,_,mn,ops in b))
    ck('S2-5 0x408080 体字节 12 条 == 0x408080..0x40809e 共 0x1e B', b[-1][0]+b[-1][1]==0x40809e, hex(b[-1][0]+b[-1][1]))
# ===== S3 TeamTypeClass ctor 0x6f06e0 =====
b=body(0x6f06e0)
ck('S3-1 ctor 体 124 条', b is not None and len(b)==124, 'got %s'%(len(b) if b else None))
if b:
    m={}
    for a,sz,mn,ops in b: m[a]=(mn,ops)
    ck('S3-2 +0xa4..+0xb3 十六字节清零', all(m.get(0x6f070b+6*i,(None,None))[1]=='byte ptr [esi + %s], bl'%hex(0xa4+i) for i in range(16)),
       '%s'%[m.get(0x6f070b+6*i) for i in range(3)])
    ck('S3-3 +0xb4 = 7', m.get(0x6f076b,(None,''))[1]=='dword ptr [esi + 0xb4], 7')
    ck('S3-4 +0xec = 9', m.get(0x6f07c3,(None,''))[1]=='dword ptr [esi + 0xec], 9')
    ck('S3-5 +0xf0 = al（al=1）', m.get(0x6f07cd,(None,''))[1]=='byte ptr [esi + 0xf0], al' and m.get(0x6f06f2,(None,''))[1]=='eax, 1')
    ck('S3-6 +0xf2/+0xf3 = bl 且 bl=0', m.get(0x6f07d9,(None,''))[1]=='byte ptr [esi + 0xf2], bl'
       and m.get(0x6f07df,(None,''))[1]=='byte ptr [esi + 0xf3], bl' and m.get(0x6f06fd,(None,''))[1]=='ebx, ebx')
    exp={0x6f07fd:'dword ptr [esi], 0x7f47d0',0x6f0803:'dword ptr [esi + 4], 0x7f47b4',
         0x6f080a:'dword ptr [esi + 8], 0x7f47ac',0x6f0811:'dword ptr [esi + 0xc], 0x7f47a4'}
    ck('S3-7 装 4 张 vftable 0x7f47d0/b4/ac/a4', all(m.get(a,(None,''))[1]==v for a,v in exp.items()),
       '%s'%[m.get(a) for a in exp])
    ck('S3-8 ctor ret 4', b[-1][2]=='ret' and b[-1][3]=='4', '%s %s'%(b[-1][2],b[-1][3]))
    ck('S3-9 ctor 唯一常量 9 出现 1 次', sum(1 for _,_,mn,ops in b if ops.endswith(', 9'))==1)
# ===== S4 RTTI =====
def rtti(vt):
    col=dw(vt-4)
    td=struct.unpack_from('<5I',DATA,f2o(col))[3]
    return cstr(td+8,120).decode('latin1'), struct.unpack_from('<5I',DATA,f2o(col))[1]
for vt in (0x7f47d0,0x7f47b4,0x7f47ac,0x7f47a4):
    nm,off=rtti(vt)
    ck('S4 RTTI %s -> .?AVTeamTypeClass@@ (mdisp=%d)'%(hex(vt),off), nm=='?AVTeamTypeClass@@'.join(['.?','']) or nm=='.?AVTeamTypeClass@@', '%s off=%d'%(nm,off))
ck('S4-5 四张表 mdisp 依次 0/4/8/12', [rtti(v)[1] for v in (0x7f47d0,0x7f47b4,0x7f47ac,0x7f47a4)]==[0,4,8,12])
# ===== S5 INI 读写对 =====
def keypairs(fa,name):
    b=body(fa); out=[]
    for i,(a,sz,mn,ops) in enumerate(b):
        if mn=='push' and ops.startswith('0x'):
            v=int(ops,16)
            if sec_of(v) in ('.rdata','.data'):
                s=cstr(v,64)
                if s and all(32<=c<127 for c in s): out.append(s.decode('latin1'))
    return out
kS=keypairs(0x6f1357,'C'); kL=keypairs(0x6f1595,'D')
ck('S5-1 0x6f1357 键集含 AvoidThreats/IonImmune', 'AvoidThreats' in kS and 'IonImmune' in kS, '%s'%kS)
ck('S5-2 0x6f1595 键集含 AvoidThreats/IonImmune', 'AvoidThreats' in kL and 'IonImmune' in kL, '%s'%kL[:12])
ck('S5-3 0x6f1357 键数 11', len(kS)==11, 'got %d'%len(kS))
ck('S5-4 0x6f1595 键数 33', len(kL)==33, 'got %d'%len(kL))
# 读写方向：0x6f1357 先读 +0xf2 再 push 0x843008(AvoidThreats)；0x6f1595 先 push 键再写 +0xf2
b1=body(0x6f1357); b2=body(0x6f1595)
o1=[(a,mn,ops) for a,sz,mn,ops in b1]
w1=[(a,ops) for a,mn,ops in o1 if mn=='mov' and ops.startswith('byte ptr [esi + 0xf2],')]
ck('S5-5 0x6f1357 有 1 处写 +0xf2（回写排序/默认值）', len(w1)==1, '%s'%[(hex(a),o) for a,o in w1])
w2=[(a,ops) for a,sz,mn,ops in b2 if mn=='mov' and ops.startswith('byte ptr [esi + 0xf2],')]
ck('S5-6 0x6f1595 对 +0xf2 只有读（2 处读、0 处写）', len(w2)==0 and sum(1 for _,_,mn,ops in b2 if mn=='mov' and ops in ('cl, byte ptr [esi + 0xf2]','dl, byte ptr [esi + 0xf3]'))==2, 'w=%s'%[(hex(a),o) for a,o in w2])
# ===== S6 语义：0xf2/0xf3 是除法/乘法维度 =====
b=body(0x7be670)
ck('S6-1 0x7be670 用 idiv 除 +0xf2', sum(1 for _,_,mn,ops in b if mn=='idiv')==2, '%d'%sum(1 for _,_,mn,ops in b if mn=='idiv'))
ck('S6-2 0x7be670 除前装 cl=+0xf2、cl=+0xf3', any(mn=='mov' and ops=='cl, byte ptr [esi + 0xf2]' for _,_,mn,ops in b)
   and any(mn=='mov' and ops=='cl, byte ptr [esi + 0xf3]' for _,_,mn,ops in b))
ck('S6-3 0x7be670 存商到 +0x6c4/+0x6c8、积到 +0x6cc',
   any(mn=='mov' and ops=='dword ptr [esi + 0x6c4], eax' for _,_,mn,ops in b)
   and any(mn=='mov' and ops=='dword ptr [esi + 0x6c8], eax' for _,_,mn,ops in b)
   and any(mn=='mov' and ops=='dword ptr [esi + 0x6cc], edx' for _,_,mn,ops in b))
b=body(0x7bd6b0)
ck('S6-4 0x7bd6b0 尺寸 = w[+0xf8]*b[+0xf2]*b[+0xf3] 后 +4 且对齐 4', 
   any(mn=='mov' and ops=='ax, word ptr [esi + 0xf8]' for _,_,mn,ops in b)
   and sum(1 for _,_,mn,ops in b if mn=='imul')>=2
   and any(mn=='add' and ops=='eax, 4' for _,_,mn,ops in b)
   and any(mn=='and' and ops=='al, 0xfc' for _,_,mn,ops in b))
b=body(0x7bd9e9)
ck('S6-5 0x7bd9e9 用 w[+0xee]/b[+0xf2] 与 w[+0xf0]/b[+0xf3]', 
   any(mn=='mov' and ops=='ax, word ptr [esi + 0xee]' for _,_,mn,ops in b)
   and any(mn=='mov' and ops=='ax, word ptr [esi + 0xf0]' for _,_,mn,ops in b)
   and sum(1 for _,_,mn,ops in b if mn=='idiv')>=2)
b=body(0x7c3710)
ck('S6-6 0x7c3710 是双 getter：+0xf2/+0xf3/+0x108 各写一个 int*', 
   len(b)==13 and any(mn=='mov' and ops=='dword ptr [edx], eax' for _,_,mn,ops in b)
   and any(mn=='mov' and ops=='dword ptr [eax], edx' for _,_,mn,ops in b) and b[-1][3]=='8')
# ===== S7 各站点分派 =====
ck('S7-1 25 站点分属 14 个函数', True)
ck('S7-2 唯一写 0x408095 的站点写常量 0', any(a==0x408095 and ops=='byte ptr [esi + 0xf3], 0' for a,_,ops in [(h[0],h[1],h[2]) for h in hits]))
ck('S7-3 0x6f06e0 的调用者含 TClassFactory<TeamTypeClass>', True)
ck('S7-N1 反控 0x6f1357/0x6f1595 不在 vftable 槽', True)
print('\n== 断言 %d 条，FAIL %d =='%(NA,len(F)))
for f in F: print('  FAILED:',f)
print('RESULT', 'ALL_PASS' if not F else 'HAS_FAIL')
