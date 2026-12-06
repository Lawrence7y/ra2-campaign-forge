# -*- coding: utf-8 -*-
"""R209-s17 m213（收口核对集）：把要写进四件套的每个数字再测一遍 + 正反控"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;r2o=P.r2o;dw=P.dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
MDL=Cs(CS_ARCH_X86,CS_MODE_32); MDL.skipdata=True
MD0=Cs(CS_ARCH_X86,CS_MODE_32)   # 无 skipdata
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
tb=RAW[r2o(TLO):r2o(THI)]
PASS=[0];FAIL=[0];LOG=[]
def ck(n,c,d=''):
    if c: PASS[0]+=1; LOG.append('PASS %s | %s'%(n,d))
    else: FAIL[0]+=1; LOG.append('FAIL %s | %s'%(n,d))
# --- 1 裸字节 ---
def addrs(pat):
    l=[];j=tb.find(pat)
    while j>=0: l.append(TLO+j); j=tb.find(pat,j+1)
    return l
A=addrs(b'\xf3\xa7'); B=addrs(b'\xf2\xa7'); S66=addrs(b'\x66\xf3\xa7')
ck('1 F3A7=235', len(A)==235, str(len(A)))
ck('2 66F3A7=5（66 前缀 ⇒ cmpsw 非 cmpsd）', len(S66)==5, str(len(S66)))
ck('3 F2A7=1', len(B)==1, str(len(B)))
ck('4 F3A6=15', len(addrs(b'\xf3\xa6'))==15, str(len(addrs(b'\xf3\xa6'))))
ck('5 指令对齐的真 cmpsd dword = 230（235-5）', len(A)-len(S66)==230, str(len(A)-len(S66)))
# --- 2 两种 capstone 口径 ---
def scan(md):
    s=set(); a=TLO
    while a<THI:
        e=min(a+0x10000,THI); o=r2o(a); o2=r2o(e)
        for addr,size,mn,ops in md.disasm_lite(RAW[o:o2 if o2 is not None else len(RAW)],a):
            if addr<a: continue
            if 'cmpsd' in mn: s.add(addr)
        a=e
    return s
C0=scan(MD0); C1=scan(MDL)
ck('6 无 skipdata 只解 112（失步自错基线）', len(C0)==112, str(len(C0)))
ck('7 skipdata 解 233', len(C1)==233, str(len(C1)))
ck('8 233 中多出 3 个无 F3 前缀的裸 A7',
   sorted(C1-(set(A)|set(B)))==[0x47a855,0x47a859,0x4fa8d5], str([hex(x) for x in sorted(C1-(set(A)|set(B)))]))
# --- 3 配对 + 分块 ---
pairs=[]; le=None; lea=None; a=TLO
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
while a<THI:
    e=min(a+0x10000,THI); o=r2o(a); o2=r2o(e)
    for addr,size,mn,ops in MDL.disasm_lite(RAW[o:o2 if o2 is not None else len(RAW)],a):
        if addr<a: continue
        if mn=='mov' and ops.startswith('edi, 0x'):
            try: le=int(ops.split(', ')[1],16); lea=addr
            except: le=None
        if 'cmpsd' in mn and le is not None and RLO<=le<RHI and addr-lea<24: pairs.append((addr,le,lea))
    a=e
ck('9 edi 配对=225', len(pairs)==225, str(len(pairs)))
ck('10 不同 edi 常量=29', len(set(x[1] for x in pairs))==29, str(len(set(x[1] for x in pairs))))
pairs.sort(); blocks=[]; cur=[pairs[0]]
for p in pairs[1:]:
    if p[0]-cur[-1][0]>0x80: blocks.append(cur); cur=[p]
    else: cur.append(p)
blocks.append(cur)
ck('11 分块=116', len(blocks)==116, str(len(blocks)))
# --- 4 构造桩族 ---
pat=b'\x8b\xc1\xc7\x40\x04\x00\x00\x00\x00\xc7\x00'
ctors=[];j=tb.find(pat)
while j>=0:
    va=TLO+j; vt=struct.unpack_from('<I',tb,j+11)[0]
    if tb[j+15]==0xc3: ctors.append((va,vt))
    j=tb.find(pat,j+1)
fam=[c for c in ctors if 0x7f3768<=c[1]<=0x7f3e88]
ck('12 构造桩=78 族=77', len(ctors)==78 and len(fam)==77, '%d/%d'%(len(ctors),len(fam)))
ck('13 代码步长 0x180 虚表步长 0x18',
   set(fam[i+1][0]-fam[i][0] for i in range(76))=={0x180}
   and set(fam[i+1][1]-fam[i][1] for i in range(76))=={0x18}, 'ok')
ck('14 第 78 个桩 0x65d430 (vt 0x7f094c) 不在族内',
   [c for c in ctors if c not in fam]==[(0x65d430,0x7f094c)], str([hex(c[0]) for c in ctors if c not in fam]))
# --- 5 族 slot0 同构 ---
def bodyD(f,cap=200):
    o=r2o(f); ins=list(MD.disasm(RAW[o:o+8*cap],f,count=cap))
    keep=[];k=0;nn=len(ins)
    while k<nn:
        x=ins[k]; keep.append(x); k+=1
        if x.bytes==b'\x90' and x.address>f: break
        if not (x.mnemonic.startswith('ret') or x.mnemonic=='int3' or x.mnemonic=='jmp'): continue
        if k>=nn: break
        nxt=ins[k].address; tg=set()
        for y in keep:
            if y.mnemonic.startswith('j'):
                for op in y.operands:
                    if getattr(op,'imm',None) is not None: tg.add(op.imm)
        if nxt in tg: continue
        break
    terms=[y for y in keep if y.mnemonic.startswith('ret') or y.mnemonic=='jmp' or y.mnemonic=='int3']
    if not terms: return keep
    end=terms[-1].address+terms[-1].size
    return [i for i in keep if i.address<end]
cnt=collections.Counter(); iidseq=collections.Counter()
for va,vt in fam:
    b=bodyD(va+0x10)
    cnt[len(b)]+=1
    ids=tuple(int(i.op_str.split(', ')[1],16) for i in b if i.mnemonic=='mov' and i.op_str.startswith('edi, 0x'))
    iidseq[ids]+=1
ck('15 77 个 slot0 体长恒 39 条', dict(cnt)=={39:77}, str(dict(cnt)))
ck('16 IID 序列恒 [0x7f7c90,0x7f7ca0]',
   list(iidseq)==[(0x7f7c90,0x7f7ca0)] and iidseq[(0x7f7c90,0x7f7ca0)]==77, str({tuple(hex(x) for x in k):v for k,v in iidseq.items()}))
# --- 6 注册器 ---
S,HI2,LO2=0x6bb9a0,0x6bd7a6,0x6bc43f
body=list(MD.disasm(RAW[r2o(S):r2o(HI2)],S))
idx={i.address:k for k,i in enumerate(body)}
cro=[i.address for i in body if i.mnemonic=='call' and i.op_str=='esi' and LO2<i.address<HI2]
ck('17 CoRegister 站点=78', len(cro)==78, str(len(cro)))
ck('18 相邻间距恒 61', set(cro[i+1]-cro[i] for i in range(77))=={61}, str(sorted(set(cro[i+1]-cro[i] for i in range(77)))))
rows=[]
for c in cro:
    k=idx[c]; args=[]; j=k-1
    while j>=0 and len(args)<5:
        i=body[j]
        if i.mnemonic=='push':
            if i.op_str.startswith('0x'): args.append(('imm',int(i.op_str,16)))
            elif i.op_str.isdigit(): args.append(('imm',int(i.op_str)))
            else: args.append((i.op_str,None))
        elif i.mnemonic in ('lea','mov'): pass
        else: break
        j-=1
    rows.append(list(reversed(args)))
ck('19 每段恰 5 实参', all(len(a)==5 for a in rows), str(collections.Counter(len(a) for a in rows)))
rc=[a[4][1] for a in rows]; pu=[a[3] for a in rows]; ct=[a[2] for a in rows]; fl=[a[1][1] for a in rows]; lp=[a[0] for a in rows]
ck('20 rclsid 78 个 .rdata 唯一', all(P.where(x)=='.rdata' for x in rc) and len(set(rc))==78, '%d'%len(set(rc)))
ck('21 dwClsContext 恒 1', set(v for t,v in ct)=={1} and set(t for t,v in ct)=={'imm'}, str(set(ct)))
ck('22 flags 恒 1', set(fl)=={1}, str(set(fl)))
ck('23 pUnk：首段 imm 0xa8e8c8，其余 77 段 eax', pu[0]==('imm',0xa8e8c8) and set(t for t,v in pu[1:])=={'eax'},
   '%s / %s'%(pu[0],set(t for t,v in pu[1:])))
ck('24 lpdwRegister 全为寄存器(lea &ebp-0xa34)', set(t for t,v in lp)<={'eax','edx','ecx'}, str(set(t for t,v in lp)))
# --- 7 容器 0xb0bc88 与 Add 0x6c6400 ---
add_sites=[i.address for i in body if i.mnemonic=='call' and i.op_str=='0x6c6400']
ck('25 注册器内 call 0x6c6400 站点=78', len(add_sites)==78, str(len(add_sites)))
movv=sum(1 for i in body if i.mnemonic=='mov' and i.op_str=='ecx, 0xb0bc88')
ck('26 注册器内 mov ecx,0xb0bc88 = 78', movv==78, str(movv))
# --- 8 调用者 ---
callers=[]
a=TLO
while a<THI:
    e=min(a+0x10000,THI); o1=r2o(a); o2=r2o(e)
    for i in MD.disasm(RAW[o1:o2 if o2 is not None else len(RAW)],a):
        if i.mnemonic=='call' and i.op_str=='0x6bb9a0': callers.append(i.address)
    a=e
ck('27 注册器 0x6bb9a0 无 E8 调用站点', callers==[], str([hex(x) for x in callers]))
# --- 9 第 77 个族的类名例外 ---
col=dw(0x7f3e88+0x14); td=dw(col+0xc); nm=P.cstr(td+8,300).decode('latin1')
ck('28 末族成员 slot5 COL 名 = .?AVStaticButtonClass@@（非 TClassFactory）', nm=='.?AVStaticButtonClass@@', nm)
n=0
for va,vt in fam:
    col=dw(vt+0x14); td=dw(col+0xc); nm2=P.cstr(td+8,300).decode('latin1')
    if nm2.startswith('.?AV?$TClassFactory@'): n+=1
ck('29 76/77 名为 TClassFactory 模板实例', n==76, str(n))
json.dump({'pairs':len(pairs),'blocks':len(blocks),'rclsid':[hex(x) for x in rc],
 'cro':len(cro),'add':len(add_sites),'callers':[]},open('m213.json','w'),indent=1)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS[0],FAIL[0]))
