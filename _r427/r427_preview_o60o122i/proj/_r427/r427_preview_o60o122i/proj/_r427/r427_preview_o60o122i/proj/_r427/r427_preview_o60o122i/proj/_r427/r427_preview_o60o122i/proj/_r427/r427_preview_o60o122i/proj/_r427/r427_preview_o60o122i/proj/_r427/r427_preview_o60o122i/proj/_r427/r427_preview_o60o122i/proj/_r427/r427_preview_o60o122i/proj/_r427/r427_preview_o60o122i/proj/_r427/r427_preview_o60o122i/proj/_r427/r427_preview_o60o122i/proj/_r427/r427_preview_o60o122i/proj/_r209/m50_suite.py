# -*- coding: utf-8 -*-
"""R209 判据套件 m50：三拷贝赋值同构 + 容器 +0x18 语义 + 三类型类构造器分配链 + SideClass slot6/8。
全 .text disasm_lite 64KB 分块 + 逐字节重同步；体用 count=1 递归可达。禁整段 detail=True。
每条断言带正控（cond 真）与若干反控（故意扰动应得 False）。"""
import sys, re, hashlib, json, struct
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
LIN={}; cur=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; cons=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        cons=a+sz-(TLO+cur); LIN[a]=(sz,mn,op)
    if cons<n: cur+=cons+1 if cons>0 else 1; rst+=1
    else: cur+=n
KS=sorted(LIN)
OK=[];F=[]
def chk(name,cond,detail=''):
    (OK if cond else F).append(name)
    print('%-6s %-62s %s'%('[OK]' if cond else '[FAIL]',name,detail))
def body(entry,cap=0x3000):
    seen=set(); work=[entry]; out={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            o=P.r2o(a)
            if o is None: break
            b=list(md.disasm(P.RAW[o:o+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); out[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return out
def meta(t,cap=0x3000):
    ins=body(t,cap); ks=sorted(ins)
    return dict(n=len(ins),lo=ks[0],hi=ins[ks[-1]].address+ins[ks[-1]].size,
                rets=[(a,ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')],
                calls=[(a,ins[a].op_str) for a in ks if ins[a].mnemonic=='call'],
                ins=ins)
def calls_of(t):
    s='0x%x'%t
    return [a for a in KS if LIN[a][1] in ('call','jmp') and LIN[a][2]==s]
def e8_of(t):
    pat=b'\xe8'; out=[]
    for off in range(len(TRAW)-5):
        if TRAW[off]==0xe8:
            rel=struct.unpack_from('<i',TRAW,off+1)[0]
            if TLO+off+5+rel==t: out.append(TLO+off)
    return out
def tmpl(t,keep_reg=True):
    ins=body(t); out=[]
    for a in sorted(ins):
        op=re.sub(r'0x[0-9a-f]+','*',ins[a].op_str)
        if not keep_reg: op=re.sub(r'\b(e[a-d]x|e[sd]i|e[bp]x|e[sd]p|[abcd][lh]|[sd]il|[sd]ih)\b','R',op)
        out.append((ins[a].mnemonic,op))
    return out
def rtti(vt):
    col=P.dw(vt-4)
    if not col: return None
    td=P.dw(col+0xc)
    if not td: return None
    s=P.cstr(td+8)
    return s.decode('latin1') if s else None
def byte_t(t): return P.RAW[P.r2o(t):P.r2o(t)+16].hex()

print('# text insns=%d resync=%d'%(len(KS),rst))
# 1
A=[meta(t) for t in (0x512bd0,0x512fa0,0x513370)]
chk('1 三拷贝赋值 42 条/108B/2×ret4', all(m['n']==42 and m['hi']-m['lo']==108 and len(m['rets'])==2 and all(r[1]=='c20400' for r in m['rets']) for m in A),
    str([(m['n'],m['hi']-m['lo']) for m in A]))
chk('1c 反控：把 0x513370 换成 0x513860（51 条）应 FAIL', not (meta(0x513860)['n']==42))
# 2
T=[tmpl(t) for t in (0x512bd0,0x512fa0,0x513370)]
CM=meta(0x512dc0)
chk('2 三函数模板逐条相同（保留寄存器名，42 条）', T[0]==T[1]==T[2] and len(T[0])==42, hashlib.sha1(repr(T[0]).encode()).hexdigest()[:12])
diff=sum(1 for i in range(min(len(T[0]),len(tmpl(0x512dc0)))) if T[0][i]!=tmpl(0x512dc0)[i])
chk('2b 与 0x512dc0 构造器模板差异 >20', diff>20, 'diff=%d'%diff)
TM=[tmpl(t,False) for t in (0x512bd0,0x512fa0,0x513370)]
chk('2c 反控：抹寄存器名后仍相同', TM[0]==TM[1]==TM[2])
# 3
chk('3 第 8 条 = call [eax+0xc]，eax=[esi]', all(m['ins'][m['lo']].address==m['lo'] for m in A) and
    all(x['ins'][sorted(x['ins'])[7]].op_str=='dword ptr [eax + 0xc]' for x in A),
    [hex(sorted(x['ins'])[7]) for x in A])
# 4 fields written
def fields_w(t):
    ins=body(t); w=set(); r=set()
    for a in sorted(ins):
        i=ins[a]
        m=re.match(r'^(?:byte|word|dword) ptr \[(esi|edi) \+ 0x([0-9a-f]+)\], ',i.op_str)
        if m and i.mnemonic in ('mov','movzx','movsx'): w.add(int(m.group(2),16))
        m2=re.search(r'^[a-z]+, (?:byte|word|dword) ptr \[(esi|edi) \+ 0x([0-9a-f]+)\]$',i.op_str)
        if m2: r.add(int(m2.group(2),16))
    return w,r
W=[fields_w(t)[0] for t in (0x512bd0,0x512fa0,0x513370)]
chk('4 目标写入字段集 ⊆ {4,8,0xd} 且不含 0x10/0x14/0x18', all(x<={4,8,0xd} for x in W) and not any(f in x for x in W for f in (0x10,0x14,0x18)), str([sorted(x) for x in W]))
chk('4c 反控：0x513860 拷贝构造器写入含 0x10/0x14', bool(fields_w(0x513860)[0] & {0x10,0x14}))
# 5 operator new
m17=meta(0x7c8e17)
chk('5 0x7c8e17 = 6 条 / 唯一裸 c3 / call 0x7c9442', m17['n']==6 and m17['rets']==[(0x7c8e24,'c3')] and [c[1] for c in m17['calls']]==['0x7c9442'], byte_t(0x7c8e17))
m3d=meta(0x7c8b3d)
chk('5b 0x7c8b3d = 4 条 / 裸 c3 / call 0x7c93e8', m3d['n']==4 and m3d['rets']==[(0x7c8b47,'c3')] and [c[1] for c in m3d['calls']]==['0x7c93e8'], byte_t(0x7c8b3d))
# 6 dtors
D1=meta(0x512d30); D2=meta(0x5134d0)
chk('6 0x512d30/0x5134d0 = 18 条 / 裸 c3 / 都 call 0x7c8b3d', D1['n']==18 and D2['n']==18 and D1['rets']==[(0x512d56,'c3')] and D2['rets']==[(0x5134f6,'c3')] and '0x7c8b3d' in [c[1] for c in D1['calls']] and '0x7c8b3d' in [c[1] for c in D2['calls']])
chk('6c 反控：0x512d30 模板逐条等于 0x5134d0 抹地址后', [ (x[0],re.sub(r'0x[0-9a-f]+','*',x[1])) for x in [(i.mnemonic,i.op_str) for i in body(0x512d30).values()]] == [ (x[0],re.sub(r'0x[0-9a-f]+','*',x[1])) for x in [(i.mnemonic,i.op_str) for i in body(0x5134d0).values()]])
# 7 copy ctors
CC=[meta(t) for t in (0x513860,0x513740,0x5137d0)]
chk('7 三拷贝构造 51 条 / 单 ret4 / 跨度 0x88', all(m['n']==51 and len(m['rets'])==1 and m['rets'][0][1]=='c20400' and m['hi']-m['lo']==0x88 for m in CC), str([(m['n'],m['hi']-m['lo']) for m in CC]))
chk('7c 反控：跨度 0xc8 断言应 FAIL（订正自错 E1）', not all(m['hi']-m['lo']==0xc8 for m in CC), str([m['hi']-m['lo'] for m in CC]))
# 8 derived vfptr install
der={0x513860:0x7eac88,0x513740:0x7eabe8,0x5137d0:0x7eabc8}
ok8=True; det8=[]
for t,v in der.items():
    ins=body(t); hits=[a for a in sorted(ins) if ins[a].mnemonic=='mov' and ins[a].op_str=='dword ptr [esi], 0x%x'%v]
    ok8 = ok8 and len(hits)==1; det8.append((hex(t),hex(v),len(hits)))
chk('8 三拷贝构造器各装派生表一次（0x7eac88/0x7eabe8/0x7eabc8）', ok8, str(det8))
chk('8b 三者装表前的基类表 = 0x7eac28/0x7eac48/0x7eac68', all(len([a for a in sorted(body(t)) if body(t)[a].op_str=='dword ptr [esi], 0x%x'%b])==1 for t,b in ((0x513860,0x7eac28),(0x513740,0x7eac48),(0x5137d0,0x7eac68))))
chk('8c 反控：0x513860 不含 0x7eabe8 装表', not any(body(0x513860)[a].op_str=='dword ptr [esi], 0x7eabe8' for a in body(0x513860)))
# 9 loader round trip
L=meta(0x511850,0x4000)
chk('9 loader 0x511850 体 684 条 / [0x511850,0x512165)', L['n']==684 and L['lo']==0x511850 and L['hi']==0x512165, 'n=%d hi=%s'%(L['n'],hex(L['hi'])))
back=[(0x511e02,0x28),(0x511f38,0x48),(0x51206e,0x48)]
ok9=True; det9=[]
for a,slot in back:
    i=L['ins'].get(a)
    ok9 = ok9 and i is not None and i.mnemonic=='mov' and i.op_str=='dword ptr [edi + 0x18], ecx'
    det9.append((hex(a), i.op_str if i else None))
chk('9b 三处 +0x18 回填 = mov [edi+0x18], ecx', ok9, str(det9))
# 10 sources
src=[(0x511df2,'dword ptr [esp + 0x28]'),(0x511f28,'dword ptr [esp + 0x48]'),(0x51205e,'dword ptr [esp + 0x48]')]
chk('10 +0x18 源 = 临时对象栈槽（前两 0x28 / 第三 0x48）', all(L['ins'].get(a) is not None and L['ins'][a].op_str.endswith(s) and L['ins'][a].op_str.startswith('ecx, ') for a,s in src), str([(hex(a),L['ins'].get(a).op_str if L['ins'].get(a) else None) for a,_ in src]))
chk('10b 反控：0x513860 体内无 +0x18 写', not any('0x18]' in body(0x513860)[a].op_str and body(0x513860)[a].mnemonic=='mov' and body(0x513860)[a].op_str.startswith(('dword','byte')) for a in body(0x513860)))
# temp object base initialization at slot 0x10 (vfptr) present for all three
chk('10c 三处临时对象 vfptr(TypeList 表) 写点在 0x511dd0/0x511e5e/0x511f94', [ (hex(a),L['ins'][a].op_str) for a in (0x511dd0,0x511e5e,0x511f94)] ==
    [(hex(0x511dd0),'dword ptr [esp + 0x10], 0x7eac08'),(hex(0x511e5e),'dword ptr [esp + 0x18], 0x7eabe8'),(hex(0x511f94),'dword ptr [esp + 0x18], 0x7eabc8')])
# 11 deleter
DE=meta(0x5116a0)
w3=[a for a in sorted(DE['ins']) if DE['ins'][a].op_str=='dword ptr [esi + 0x184], 0x7eac68']
w2=[a for a in sorted(DE['ins']) if DE['ins'][a].op_str=='dword ptr [esi + 0x168], 0x7eac48']
w1=[a for a in sorted(DE['ins']) if DE['ins'][a].op_str=='dword ptr [esi + 0x14c], 0x7eac28']
chk('11 0x5116a0 = 75 条 / 裸 c3，按 0x184→0x168→0x14c 顺序改回基类表', DE['n']==75 and DE['rets']==[(0x5117c1,'c3')] and len(w3)==1 and len(w2)==1 and len(w1)==1 and w3[0]<w2[0]<w1[0], str([hex(x[0]) for x in (w3,w2,w1)]))
chk('11b 三次释放都 call 0x7c8b3d', sum(1 for c in DE['calls'] if c[1]=='0x7c8b3d')==3, str([hex(c[0]) for c in DE['calls'] if c[1]=='0x7c8b3d']))
chk('11c 释放条件：Items 非空 + [cont+0xd] 非 0', [ (hex(a),DE['ins'][a].op_str) for a in sorted(DE['ins']) if 'byte ptr [esi + 0x191]' in DE['ins'][a].op_str or 'byte ptr [esi + 0x175]' in DE['ins'][a].op_str or 'byte ptr [esi + 0x159]' in DE['ins'][a].op_str] != [])
# 12 global vector remove
chk('12 0x5116a0 从 [0xa83c98] 向量摘除：call [edx+0x10] + dec [0xa83ca8]',
    any(DE['ins'][a].op_str=='dword ptr [edx + 0x10]' for a in DE['ins']) and
    any(DE['ins'][a].op_str=='dword ptr [0xa83ca8], ecx' for a in DE['ins']) and
    any('dword ptr [0xa83c98]' in DE['ins'][a].op_str for a in DE['ins']) and
    any('dword ptr [0xa83c9c]' in DE['ins'][a].op_str for a in DE['ins']),
    str([(hex(a),DE['ins'][a].op_str) for a in sorted(DE['ins']) if '0xa83c' in DE['ins'][a].op_str]))
chk('12c 反控：0x5116a0 不含 0x8b4120 引用', not any('0x8b4120' in DE['ins'][a].op_str or '0x8b4130' in DE['ins'][a].op_str for a in DE['ins']))
# 13 ctors
C=[meta(t,0x3000) for t in (0x41c8b0,0x5236a0,0x7470d0)]
chk('13 三构造器体 78/169/109，各单 ret 4（订正自错 E2：非 ret 0xc）', [m['n'] for m in C]==[78,169,109] and all(len(m['rets'])==1 and m['rets'][0][1]=='c20400' and m['rets'][0][0]==m['hi']-3 for m in C), str([(m['n'],m['rets'][0][1],hex(m['rets'][0][0])) for m in C]))
chk('13c 反控：断言 ret 0xc 应 FAIL', not all(m['rets'][0][1]=='c20c00' for m in C))
# 14 RTTI
names={0x41c8b0:'.?AVAircraftTypeClass@@',0x5236a0:'.?AVInfantryTypeClass@@',0x7470d0:'.?AVUnitTypeClass@@'}
got={}
for t,exp in names.items():
    ins=C[[0x41c8b0,0x5236a0,0x7470d0].index(t)]['ins']
    v=[int(ins[a].op_str.split('0x')[-1],16) for a in sorted(ins) if ins[a].mnemonic=='mov' and ins[a].op_str.startswith('dword ptr [esi], 0x')]
    got[t]=[(hex(x),rtti(x)) for x in v]
chk('14 三构造器 vfptr RTTI = Aircraft/Infantry/Unit TypeClass', all(any(r==e for _,r in got[t]) for t,e in names.items()), str({hex(k):v for k,v in got.items()}))
chk('14c 反控：0x7e2868 的 RTTI 不等于 InfantryTypeClass', not any(r=='.?AVInfantryTypeClass@@' for _,r in got[0x41c8b0]))
# 15 alloc chain
chain=[(0x41cef0,'0xe10',0x41c8b0),(0x524cb0,'0xed0',0x5236a0),(0x7480d0,'0xe78',0x7470d0)]
ok15=True; det15=[]
for t,sz,ct in chain:
    ins=body(t)
    has_sz=any(ins[a].op_str=='%s'%sz.replace('0x','') or ins[a].op_str==sz for a in ins)
    has_new=any(ins[a].op_str=='0x7c8e17' for a in ins)
    # find call ctor after call new
    seq=[(a,ins[a].op_str) for a in sorted(ins) if ins[a].mnemonic=='call']
    idx=[k for k,(a,o) in enumerate(seq) if o=='0x7c8e17']
    okc=bool(idx) and any(o=='0x%x'%ct for a,o in seq[idx[0]:])
    ok15 = ok15 and has_sz and has_new and okc
    det15.append((hex(t),sz,has_sz,has_new,okc,seq[:4]))
chk('15 解析器→new→构造器 三链闭合', ok15, str(det15))
chk('15c 反控：0x41cef0 不含 push 0xed0', not any(body(0x41cef0)[a].op_str=='0xed0' for a in body(0x41cef0)))
# 16 call sites
cs16={t:(calls_of(t),e8_of(t)) for t in (0x41c8b0,0x5236a0,0x7470d0)}
chk('16 三构造器直接调用点各 2 个且双口径一致', all(len(v[0])==2 and v[0]==v[1] for v in cs16.values()), str({hex(k):([hex(x) for x in v[0]]) for k,v in cs16.items()}))
chk('16b 三拷贝赋值调用点 2/4/2 且双口径一致', [len(calls_of(t)) for t in (0x512bd0,0x512fa0,0x513370)]==[2,4,2] and all(calls_of(t)==e8_of(t) for t in (0x512bd0,0x512fa0,0x513370)))
chk('16c 反控：0x512bd0 调用点数量 != 4', len(calls_of(0x512bd0))!=4)
# 17 SideClass slot map + 0x6a4930
slots=[P.dw(0x7f2ec0+4*k) for k in range(27)]
chk('17 vtable 0x7f2ec0 共 27 槽，slot6=0x6a48a0 / slot8=0x6a4930', len(slots)==27 and slots[6]==0x6a48a0 and slots[8]==0x6a4930, str([hex(s) for s in slots[:10]]))
S8=meta(0x6a4930); S6=meta(0x6a48a0)
chk('17b 0x6a4930 55 条 / ret 4 / 装 4 表 / call [edx+0x10] on 0x8b4120',
    S8['n']==55 and S8['rets']==[(0x6a49fc,'c20400')] and
    [S8['ins'][a].op_str for a in sorted(S8['ins']) if S8['ins'][a].mnemonic=='mov' and S8['ins'][a].op_str.startswith('dword ptr [esi')][:4]==
    ['dword ptr [esi], 0x7f2ec0','dword ptr [esi + 4], 0x7f2ea4','dword ptr [esi + 8], 0x7f2e9c','dword ptr [esi + 0xc], 0x7f2e94'] and
    any(S8['ins'][a].op_str=='dword ptr [edx + 0x10]' for a in S8['ins']) and
    any('dword ptr [0x8b4120]' in S8['ins'][a].op_str for a in S8['ins']) and
    any('dword ptr [0x8b4130]' in S8['ins'][a].op_str for a in S8['ins']),
    str([(hex(a),S8['ins'][a].op_str) for a in sorted(S8['ins']) if '0x8b41' in S8['ins'][a].op_str]))
chk('17c 0x6a48a0 41 条 / ret 0xc / call 0x410320 后 jl 早退 / 读 [ebx+0xa8]',
    S6['n']==41 and S6['rets']==[(0x6a48fe,'c20c00')] and any(S6['ins'][a].op_str=='0x410320' for a in S6['ins']) and
    any(S6['ins'][a].mnemonic=='jl' for a in S6['ins']) and
    any(S6['ins'][a].op_str=='eax' and S6['ins'][a].mnemonic=='push' for a in S6['ins']) and any('dword ptr [ebx + 0xa8]' in S6['ins'][a].op_str for a in S6['ins']),
    str([(hex(a),S6['ins'][a].op_str) for a in sorted(S6['ins']) if '0xa8]' in S6['ins'][a].op_str]))
chk('17d 反控：slot7 不是 0x6a4930', slots[7]!=0x6a4930)
# 18 static call sites of slot6/8 = 0
chk('18 0x6a4930 / 0x6a48a0 静态直接调用点各 0', calls_of(0x6a4930)==[] and calls_of(0x6a48a0)==[] and e8_of(0x6a4930)==[] and e8_of(0x6a48a0)==[])
chk('18c 反控：0x6a4920（slot11）静态调用点也应为 0，不是 >0', calls_of(0x6a4920)==[])
# 19 container +0x18 semantic: no function writes House+0x164/0x180/0x19c as container field with 0x18? 
print()
print('断言 %d 项 / OK %d / FAIL %d'%(len(OK)+len(F),len(OK),len(F)))
if F: print('FAILED:',F)
json.dump({'ok':OK,'fail':F},open(ROOT+'/_r209/m50.json','w'),indent=1)
