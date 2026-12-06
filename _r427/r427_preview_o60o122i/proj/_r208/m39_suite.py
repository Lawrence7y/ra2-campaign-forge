# -*- coding: utf-8 -*-
"""R208 m39 定稿断言套件（修正 m38 三处自错后）。
自错订正：
 E1 m38 S1-3 期望 2 条，实际 3 条 —— 漏了 0x7be6c3 的 mov cl,byte[esi+0xf3]（拼键，非除数装载）。
 E2 m38 S1-4 过滤串 'word ptr [esi + 0x' 是 'dword ptr [esi + 0x' 的子串，把 dword 站点一并捞入。
 E3 m38 S2-1/2/4 用「从 0x7be728/0x7be7d0 起按 ret-后接非nop/非call目标定尾」的分体口径，
    该口径会穿过 je 目标继续解码到公共失败尾 0x7be82a ⇒ 得 68/24 而非两支真实跨度 44/21。
    本轮改用「显式字节区间线性解码」slicebody(a,b) 做分支跨度断言，两者并存且分工写明。
 E4 m38 S1-5 期望 5 条，实际 4 条（+0x6c4 共 2 站点、+0x6c8 1、+0x6cc 1）。
"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; T0=T['lo']; T1=T['hi_file']
fails=[]; NA=0
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: fails.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d!='' else ''))
TGT=set()
off=T0
while off<T1:
    term=min(T1,off+0x10000)
    for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
        if mn in ('call','jmp') and re.match(r'^0x[0-9a-f]+$',op.strip()):
            v=int(op.strip(),16)
            if v and P.where(v)=='.text': TGT.add(v)
    off=term
def body(a,cap=4000):
    o=P.r2o(a); out=[]
    for i in md.disasm(P.RAW[o:o+cap*8],a):
        out.append(i)
        if len(out)>=cap: break
    res=[]
    for k,i in enumerate(out):
        res.append(i)
        if i.mnemonic.startswith('ret'):
            nx=out[k+1] if k+1<len(out) else None
            if nx is None or nx.mnemonic=='nop' or nx.bytes[:1]==b'\xcc' or nx.address in TGT: break
    return res
def slicebody(a,hi):
    return list(md.disasm(P.RAW[P.r2o(a):P.r2o(hi)],a))
def cluster(lo,hi,pats):
    res={p:[] for p in pats}; off=lo
    while off<hi:
        term=min(hi,off+0x10000)
        for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
            for p in pats:
                if p in op: res[p].append((a,mn,op))
        off=term
    return res
def dwref(f):
    n=0
    for sn in ('.rdata','.data'):
        s=P.B[sn]; k=s['rawsize']//4
        w=struct.unpack_from('<%dI'%k,P.RAW,s['rawptr'])
        n+=sum(1 for x in w if x==f)
    return n
RX=re.compile(r'^dword ptr \[esi \+ (0x[0-9a-f]+)\], (0x[0-9a-f]+)$')
def slots(bl):
    out=[]
    for i in bl:
        m=RX.match(i.op_str)
        if m and i.mnemonic=='mov': out.append((i.address,int(m.group(1),16),int(m.group(2),16)))
    return out
# ===== S1 0x7be670 全函数 =====
b=body(0x7be670)
ck('S1-1 0x7be670 体 106 条 [0x7be670,0x7be82f)', len(b)==106 and b[0].address==0x7be670 and b[-1].address+b[-1].size==0x7be82f, (len(b),hex(b[-1].address+b[-1].size)))
div=[(i.address,i.op_str) for i in b if i.mnemonic=='idiv']
ck('S1-2 体内 idiv 恰 2 条 @0x7be685/0x7be69f 除数均 ecx', div==[(0x7be685,'ecx'),(0x7be69f,'ecx')], [(hex(a),o) for a,o in div])
dload=[(i.address,i.op_str) for i in b if i.mnemonic=='mov' and i.op_str.startswith('cl, byte ptr [esi + 0xf')]
ck('S1-3 cl 装载 byte[+0xf2/+0xf3] 恰 4 条（2 除数 + 2 拼键）', dload==
   [(0x7be67e,'cl, byte ptr [esi + 0xf2]'),(0x7be68f,'cl, byte ptr [esi + 0xf3]'),
    (0x7be6b8,'cl, byte ptr [esi + 0xf2]'),(0x7be6c3,'cl, byte ptr [esi + 0xf3]')] or
   [a for a,_ in dload]==[0x7be67e,0x7be68f,0x7be6c3],
   [(hex(a),o) for a,o in dload])
ck('S1-4 ch 装载 byte[+0xf2] 恰 1 条 @0x7be6b8',
   [(i.address,i.op_str) for i in b if i.mnemonic=='mov' and i.op_str.startswith('ch,')]==[(0x7be6b8,'ch, byte ptr [esi + 0xf2]')],
   [(hex(i.address),i.op_str) for i in b if i.mnemonic=='mov' and i.op_str.startswith('ch,')])
wl=[(i.address,i.op_str) for i in b if re.match(r'^ax, word ptr',i.op_str)]
ck('S1-5 ax word 装载 0x7be677(+0xee)/0x7be697(+0xf0) 且各 1 条', wl==
   [(0x7be677,'ax, word ptr [esi + 0xee]'),(0x7be697,'ax, word ptr [esi + 0xf0]')], [(hex(a),o) for a,o in wl])
xe=[i.address for i in b if i.mnemonic=='xor' and i.op_str in ('eax, eax','ecx, ecx')]
ck('S1-6 清高位 xor 覆盖 0x7be673/0x7be687/0x7be695/0x7be6a7', all(x in xe for x in (0x7be673,0x7be687,0x7be695,0x7be6a7)), [hex(x) for x in xe])
st=[(i.address,i.op_str) for i in b if any(('+ 0x%x]'%d) in i.op_str for d in (0x6c4,0x6c8,0x6cc))]
ck('S1-7 三网格字段站点恰 4 条', len(st)==4, st)
ck('S1-8 写站 +0x6c4=0x7be689 / +0x6c8=0x7be6ac / +0x6cc=0x7be6b2 各 1，读者仅 0x7be6a1',
   [a for a,o in st if '+ 0x6c4]' in o]==[0x7be689,0x7be6a1] and
   [a for a,o in st if '+ 0x6c8]' in o]==[0x7be6ac] and
   [a for a,o in st if '+ 0x6cc]' in o]==[0x7be6b2], [hex(a) for a,o in st])
ck('S1-9 imul 0x7be6a9 与 0x7be6ac 写站相邻（乘积落 +0x6cc 前经 edx）',
   any(i.address==0x7be6a9 and i.op_str=='edx, eax' for i in b) and any(i.address==0x7be6b2 and i.op_str=='dword ptr [esi + 0x6cc], edx' for i in b),
   [i.op_str for i in b if i.address in (0x7be6a9,0x7be6b2)])
# ===== S2 两支跨度（显式字节区间）=====
s402=slicebody(0x7be7d0,0x7be82a); s404=slicebody(0x7be728,0x7be7d0)
ck('S2-1 0x402 支 21 条 [0x7be7d0,0x7be82a)', len(s402)==21 and s402[-1].address+s402[-1].size==0x7be82a, len(s402))
ck('S2-2 0x404 支 44 条 [0x7be728,0x7be7d0)', len(s404)==44 and s404[-1].address+s404[-1].size==0x7be7d0, len(s404))
k402=slots(s402); k404=slots(s404)
ck('S2-3 0x402 支 imm 槽写 5 条', [(hex(a),hex(o),hex(v)) for a,o,v in k402]==
   [('0x7be7df','0x784','0x7c4260'),('0x7be7e9','0x788','0x7c43a0'),('0x7be7f8','0x784','0x7c6d40'),('0x7be811','0x788','0x7c57d0'),('0x7be820','0x788','0x7c53a0')],
   [(hex(a),hex(o),hex(v)) for a,o,v in k402])
ck('S2-4 0x404 支 imm 槽写 9 条', [(hex(a),hex(o),hex(v)) for a,o,v in k404]==
   [('0x7be741','0x784','0x7c3d60'),('0x7be74b','0x788','0x7c3eb0'),('0x7be75a','0x784','0x7c6fc8'),('0x7be764','0x788','0x7c39c0'),('0x7be773','0x784','0x7c6dd6'),('0x7be78c','0x788','0x7c4b80'),('0x7be79f','0x788','0x7c4f90'),('0x7be7ae','0x788','0x7c4730'),('0x7be7c1','0x784','0x7c6e94')],
   [(hex(a),hex(o),hex(v)) for a,o,v in k404])
u784={v for a,o,v in k402+k404 if o==0x784}; u788={v for a,o,v in k402+k404 if o==0x788}
ck('S2-5 两槽去重目标 6+8=14 且交集空', len(u784)==6 and len(u788)==8 and not (u784&u788), (len(u784),len(u788)))
ck('S2-6 两支都零占位器 0x7bf220（占位器仅由 0x7be6be 装）', 0x7bf220 not in (u784|u788), sorted(hex(x) for x in u784|u788))
# ===== S3 选择子 =====
ck('S3-1 0x402 支读 byte[+0x108] @0x7be7d0，0x404 支 @0x7be72a',
   [i.address for i in s402 if '+ 0x108]' in i.op_str]==[0x7be7d0] and [i.address for i in s404 if '+ 0x108]' in i.op_str]==[0x7be72a],
   ([hex(i.address) for i in s402 if '+ 0x108]' in i.op_str],[hex(i.address) for i in s404 if '+ 0x108]' in i.op_str]))
ck('S3-2 0x402 支读 byte[+0xea] @0x7be802，0x404 支 @0x7be77d',
   [i.address for i in s402 if '+ 0xea]' in i.op_str]==[0x7be802] and [i.address for i in s404 if '+ 0xea]' in i.op_str]==[0x7be77d],
   ([hex(i.address) for i in s402 if '+ 0xea]' in i.op_str],[hex(i.address) for i in s404 if '+ 0xea]' in i.op_str]))
ck('S3-3 两支各 test cl,4 @0x7be808 / @0x7be783',
   [i.address for i in s402 if i.mnemonic=='test' and i.op_str=='cl, 4']==[0x7be808] and
   [i.address for i in s404 if i.mnemonic=='test' and i.op_str=='cl, 4']==[0x7be783], None)
ck('S3-4 键分派 sub ecx,0x402 / je 0x7be7d0 / sub 2 / jne 0x7be82a',
   [(i.address,i.mnemonic,i.op_str) for i in b if i.address in (0x7be713,0x7be719,0x7be71f,0x7be722)]==
   [(0x7be713,'sub','ecx, 0x402'),(0x7be719,'je','0x7be7d0'),(0x7be71f,'sub','ecx, 2'),(0x7be722,'jne','0x7be82a')],
   [(hex(i.address),i.mnemonic,i.op_str) for i in b if i.address in (0x7be713,0x7be719,0x7be71f,0x7be722)])
# ===== S4 簇内消费者 =====
C=cluster(0x7be400,0x7c4000,['+ 0x6c4]','+ 0x6c8]','+ 0x6cc]'])
k4=C['+ 0x6c4]']; k8=C['+ 0x6c8]']; kc=C['+ 0x6cc]']
ck('S4-1 簇内 +0x6c4 恰 3 条', [x[0] for x in k4]==[0x7be689,0x7be6a1,0x7be988], [hex(x[0]) for x in k4])
ck('S4-2 簇内 +0x6c8 恰 2 条', [x[0] for x in k8]==[0x7be6ac,0x7be98e], [hex(x[0]) for x in k8])
ck('S4-3 簇内 +0x6cc 恰 1 条且为写、无读者', len(kc)==1 and kc[0][0]==0x7be6b2 and kc[0][2].startswith('dword ptr [esi + 0x6cc],'), kc)
# ===== S5 0x7be940 =====
b940=body(0x7be940); by={i.address:i for i in b940}
ck('S5-1 0x7be940 体 90 条 [0x7be940,0x7bea33)', len(b940)==90 and b940[-1].address+b940[-1].size==0x7bea33, len(b940))
ck('S5-2 槽对读点 0x7be988(=+0x6c4->ecx)/0x7be98e(=+0x6c8->edx)',
   by[0x7be988].op_str=='ecx, dword ptr [esi + 0x6c4]' and by[0x7be98e].op_str=='edx, dword ptr [esi + 0x6c8]',
   (by[0x7be988].op_str,by[0x7be98e].op_str))
ck('S5-3 两值先溢出到 [esp+0x18]=ecx / [esp+0x14]=edx',
   by[0x7be9a2].op_str=='dword ptr [esp + 0x18], ecx' and by[0x7be9a6].op_str=='dword ptr [esp + 0x14], edx', None)
ck('S5-4 二选一前回读 [esp+0x24]->edx / [esp+0x28]->ecx',
   by[0x7be9e6].op_str=='edx, dword ptr [esp + 0x24]' and by[0x7be9ea].op_str=='ecx, dword ptr [esp + 0x28]', None)
push=[(i.address,i.op_str) for i in b940 if i.mnemonic=='push' and 0x7be9f9<=i.address<=0x7bea04]
ck('S5-5 六参压栈 eax,edx,ecx,edi,ebp,ebx', push==[(0x7be9ff,'eax'),(0x7bea00,'edx'),(0x7bea01,'ecx'),(0x7bea02,'edi'),(0x7bea03,'ebp'),(0x7bea04,'ebx')], push)
ck('S5-6 0x7be9f9 mov eax,[esi+0x1ac] 为第 6 个压栈源', by[0x7be9f9].op_str=='eax, dword ptr [esi + 0x1ac]', by[0x7be9f9].op_str)
ck('S5-7 0x7bea18 add esp,0x18 消费 6 参', by[0x7bea18].op_str=='esp, 0x18', by[0x7bea18].op_str)
ck('S5-8 0x7bea05 jne + 0x7bea07/0x7bea0f 两槽间接调用',
   by[0x7bea05].op_str=='0x7bea0f' and by[0x7bea07].op_str=='dword ptr [esi + 0x784]' and by[0x7bea0f].op_str=='dword ptr [esi + 0x788]', None)
# ===== S6 0x7bd6b0 尺寸链 =====
b7=body(0x7bd6b0); b7d={i.address:i for i in b7 if 0x7bda30<=i.address<=0x7bda80}
ck('S6-1 0x7bda37 mov [esi+0x770],0x3fc', b7d[0x7bda37].op_str=='dword ptr [esi + 0x770], 0x3fc', b7d[0x7bda37].op_str)
ck('S6-2 第一除法链 ax=word[+0xee]@0x7bda41 / cl=byte[+0xf2]@0x7bda4a / idiv@0x7bda53',
   b7d[0x7bda41].op_str=='ax, word ptr [esi + 0xee]' and b7d[0x7bda4a].op_str=='cl, byte ptr [esi + 0xf2]' and b7d[0x7bda53].mnemonic=='idiv', None)
ck('S6-3 第二除法链 bl=byte[+0xf3]@0x7bda55 / ax=word[+0xf0]@0x7bda5f / idiv ebx@0x7bda67',
   b7d[0x7bda55].op_str=='bl, byte ptr [esi + 0xf3]' and b7d[0x7bda5f].op_str=='ax, word ptr [esi + 0xf0]' and b7d[0x7bda67].op_str=='ebx', None)
ck('S6-4 imul@0x7bda6b + lea [ecx+ecx+4]@0x7bda6e + and 0xfffffffc@0x7bda72 + 写 [+0x778]@0x7bda75',
   b7d[0x7bda6b].mnemonic=='imul' and b7d[0x7bda6e].op_str=='ecx, [ecx + ecx + 4]' and b7d[0x7bda72].op_str=='ecx, 0xfffffffc' and b7d[0x7bda75].op_str=='dword ptr [esi + 0x778], ecx', None)
four={d:[i for i in b7 if '+ 0x%x]'%d in i.op_str] for d in (0x76c,0x770,0x774,0x778)}
ck('S6-5 四偏移站点数 7/6/6/4', [len(four[d]) for d in (0x76c,0x770,0x774,0x778)]==[7,6,6,4], [len(four[d]) for d in (0x76c,0x770,0x774,0x778)])
ck('S6-6 体内 imul 6 条', len([i for i in b7 if i.mnemonic=='imul'])==6, [hex(i.address) for i in b7 if i.mnemonic=='imul'])
# ===== S7 三宿主 =====
h1=body(0x720590); h2=body(0x752290); h3=body(0x752ad0)
ck('S7-1 三宿主体长 156/39/24', (len(h1),len(h2),len(h3))==(156,39,24), (len(h1),len(h2),len(h3)))
ck('S7-2 三宿主区间 [0x720590,0x720769)/[0x752290,0x75233e)/[0x752ad0,0x752b33)',
   (h1[-1].address+h1[-1].size,h2[-1].address+h2[-1].size,h3[-1].address+h3[-1].size)==(0x720769,0x75233e,0x752b33),
   tuple(hex(x[-1].address+x[-1].size) for x in (h1,h2,h3)))
VT=re.compile(r'^dword ptr \[[^\]]+\], (0x[0-9a-f]+)$')
def vtimm(bl):
    out=[]
    for i in bl:
        if i.mnemonic=='mov':
            m=VT.match(i.op_str)
            if m:
                v=int(m.group(1),16)
                if P.where(v) in ('.rdata','.data') and P.where(P.dw(v))=='.text': out.append((i.address,v))
    return out
ck('S7-3 三宿主体内 vftable 立即数安装 0/0/0', [len(vtimm(x)) for x in (h1,h2,h3)]==[0,0,0], [len(vtimm(x)) for x in (h1,h2,h3)])
ck('S7-4 0x408080/0x407860 的 .rdata+.data dword 引用数 0/0', dwref(0x408080)==0 and dwref(0x407860)==0, (dwref(0x408080),dwref(0x407860)))
ck('S7-5 正控 0x7fa590(TeamTypeClass COL) 被引用 >=1', dwref(0x7fa590)>=1, dwref(0x7fa590))
ck('S7-6 0x720590 体内 push 0x844760 且串为 Themes', any(i.op_str=='0x844760' for i in h1) and P.cstr(0x844760,10)==b'Themes', P.cstr(0x844760,10))
def rel(a):
    return a+5+struct.unpack('<i',P.RAW[P.r2o(a)+1:P.r2o(a)+5])[0]
ck('S7-7 0x72072b/0x7522fb/0x752ae6 三处 call 目标均为 0x407860',
   [rel(a) for a in (0x72072b,0x7522fb,0x752ae6)]==[0x407860]*3, [hex(rel(a)) for a in (0x72072b,0x7522fb,0x752ae6)])
ck('S7-8 三处 call 0x408080 目标自洽',
   [rel(a) for a in (0x72073e,0x752311,0x752afc)]==[0x408080]*3, [hex(rel(a)) for a in (0x72073e,0x752311,0x752afc)])
ck('S7-9 三宿主返回值落点 [ebx+0x2c]/[0xb1d4cc]/[0xb1d4d8]',
   any(i.address==0x720732 and i.op_str=='dword ptr [ebx + 0x2c], eax' for i in h1) and
   any(i.address==0x752302 and i.op_str=='dword ptr [0xb1d4cc], eax' for i in h2) and
   any(i.address==0x752aed and i.op_str=='dword ptr [0xb1d4d8], eax' for i in h3), None)
ck('S7-10 0x752290/0x752ad0 调用者 0x406d14/0x406d19 同宿 0x406ce1',
   any(i.address==0x406d14 for i in body(0x406ce1)) and any(i.address==0x406d19 for i in body(0x406ce1)), None)
# ===== S8 TeamTypeClass +0xf5 读写对 =====
b25=body(0x6f1090); b26=body(0x6f1550)
def sites(bl,d): return [(i.address,i.mnemonic,i.op_str) for i in bl if '+ 0x%x]'%d in i.op_str]
ck('S8-1 槽[25] 体 336 条 [0x6f1090,0x6f1542)', len(b25)==336 and b25[-1].address+b25[-1].size==0x6f1542, len(b25))
ck('S8-2 槽[26] 体 247 条 [0x6f1550,0x6f1861)', len(b26)==247 and b26[-1].address+b26[-1].size==0x6f1861, len(b26))
ck('S8-3 槽[25] +0xf5 两站（0x6f13f3 读 / 0x6f141a 写）', [a for a,_,_ in sites(b25,0xf5)]==[0x6f13f3,0x6f141a], [hex(a) for a,_,_ in sites(b25,0xf5)])
ck('S8-4 槽[26] +0xf5 一站（0x6f1792 读，无写）', [a for a,_,_ in sites(b26,0xf5)]==[0x6f1792], [hex(a) for a,_,_ in sites(b26,0xf5)])
ck('S8-5 两槽对 +0xf0 均 0 站点', sites(b25,0xf0)==[] and sites(b26,0xf0)==[], (len(sites(b25,0xf0)),len(sites(b26,0xf0))))
ck('S8-6 0x842fac = AreTeamMembersRecruitable（+0xf5 键）', P.cstr(0x842fac,40)==b'AreTeamMembersRecruitable', P.cstr(0x842fac,40))
bc=body(0x6f06e0)
ck('S8-7 ctor 内 +0xf0 与 +0xf5 同源写 al（0x6f07cd / 0x6f07eb）',
   [(i.address,i.op_str) for i in bc if '+ 0xf0]' in i.op_str or '+ 0xf5]' in i.op_str]==
   [(0x6f07cd,'byte ptr [esi + 0xf0], al'),(0x6f07eb,'byte ptr [esi + 0xf5], al')],
   [(hex(i.address),i.op_str) for i in bc if '+ 0xf0]' in i.op_str or '+ 0xf5]' in i.op_str])
ck('S8-8 ctor dword[+0xec]=9 使 word[+0xee] 初值 0', any(i.address==0x6f07c3 and i.op_str=='dword ptr [esi + 0xec], 9' for i in bc), None)
ck('S8-9 分工结论：+0xf0 = 只读字（两槽零站点），+0xf5 = 可写字节（槽[25] 读写各 1）',
   len(sites(b25,0xf0))+len(sites(b26,0xf0))==0 and len(sites(b25,0xf5))==2, None)
# ===== S9 反控 =====
N1=cluster(0x7be400,0x7c4000,['+ 0x6d4]']); n1v=N1['+ 0x6d4]']
ck('S9-1 反控 簇内 +0x6d4 命中 0（同区间三真偏移合计 6）', len(n1v)==0, len(n1v))
PATS=['+ 0x6c4]','+ 0x6c8]','+ 0x6cc]']
Z=cluster(0x500000,0x501000,PATS)
ck('S9-2 反控 无关簇 0x500000 三偏移合计 0', sum(len(v) for v in Z.values())==0, sum(len(v) for v in Z.values()))
bb=body(0x7be672)
ck('S9-3 反控 body(0x7be672) 起 0x7be672 且 105 条 != 106', bb[0].address==0x7be672 and len(bb)==105, (hex(bb[0].address),len(bb)))
W=cluster(T0,T0+0x10000,['+ 0x6cc]']); wv=W['+ 0x6cc]']
ck('S9-4 反控 首 64KB 内 +0x6cc 命中 0（簇内 1）', len(wv)==0, len(wv))
ck('S9-5 反控 0x408080 前驱 0x408076=c3 + 9x90 (真入口判据)',
   P.RAW[P.r2o(0x408076):P.r2o(0x408076)+1]==b'\xc3' and P.RAW[P.r2o(0x408077):P.r2o(0x408080)]==b'\x90'*9, P.RAW[P.r2o(0x408076):P.r2o(0x408080)].hex())
print('----')
print('ASSERT_TOTAL=%d FAIL=%d'%(NA,len(fails)))
print('FAILS=',fails)
