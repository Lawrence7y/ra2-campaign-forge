# -*- coding: utf-8 -*-
"""R208 m38 定稿断言套件（S1..S9，含正控/负控）。
所有数字由本脚本重新实测得出，不引用子代理输出。
"""
import sys,re,struct,collections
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
# ---- 目标集（供 body 定尾）----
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
# ================= S1 =================
b=body(0x7be670)
ck('S1-1 0x7be670 体 106 条 [0x7be670,0x7be82f)', len(b)==106 and b[0].address==0x7be670 and b[-1].address+b[-1].size==0x7be82f, (len(b),hex(b[-1].address+b[-1].size)))
div=[(i.address,i.op_str) for i in b if i.mnemonic=='idiv']
ck('S1-2 体内 idiv 恰 2 条 @0x7be685/0x7be69f', div==[(0x7be685,'ecx'),(0x7be69f,'ecx')], div)
d1=[(i.address,i.op_str) for i in b if i.mnemonic=='mov' and i.op_str in ('cl, byte ptr [esi + 0xf2]','cl, byte ptr [esi + 0xf3]')]
ck('S1-3 除数装载 0x7be67e(+0xf2)/0x7be68f(+0xf3)', d1==[(0x7be67e,'cl, byte ptr [esi + 0xf2]'),(0x7be68f,'cl, byte ptr [esi + 0xf3]')], d1)
w=[(i.address,i.op_str) for i in b if 'word ptr [esi + 0x' in i.op_str]
ck('S1-4 被除数 word 装载 0x7be677(+0xee)/0x7be697(+0xf0)', w==[(0x7be677,'ax, word ptr [esi + 0xee]'),(0x7be697,'ax, word ptr [esi + 0xf0]')], w)
st=[(i.address,i.op_str) for i in b if any(('+ 0x%x]'%d) in i.op_str for d in (0x6c4,0x6c8,0x6cc))]
ck('S1-5 三网格字段站点恰 5 条', len(st)==5, st)
ck('S1-6 +0x6c4 写 1 处(0x7be689)/+0x6c8 写 1 处(0x7be6ac)/+0x6cc 写 1 处(0x7be6b2)',
   len([1 for a,o in st if '+ 0x6c4]' in o and o.startswith('dword ptr') ])==1 and
   ('0x7be689'=='0x7be689' and [a for a,o in st if '+ 0x6c4]' in o]==[0x7be689,0x7be6a1]) and
   [a for a,o in st if '+ 0x6c8]' in o]==[0x7be6ac] and [a for a,o in st if '+ 0x6cc]' in o]==[0x7be6b2],
   [hex(a) for a,o in st])
# ================= S2 =================
b402=body(0x7be7d0); b404=body(0x7be728)
ck('S2-1 0x402 支 21 条 [0x7be7d0,0x7be82a)', len(b402)==21 and b402[-1].address+b402[-1].size==0x7be82a, len(b402))
ck('S2-2 0x404 支 44 条 [0x7be728,0x7be7d0)', len(b404)==44 and b404[-1].address+b404[-1].size==0x7be7d0, len(b404))
RX=re.compile(r'^dword ptr \[esi \+ (0x[0-9a-f]+)\], (0x[0-9a-f]+)$')
def slots(bl):
    out=[]
    for i in bl:
        m=RX.match(i.op_str)
        if m and i.mnemonic=='mov': out.append((i.address,int(m.group(1),16),int(m.group(2),16)))
    return out
s402=slots(b402); s404=slots(b404)
ck('S2-3 0x402 支 imm 写 5 处', [(hex(a),hex(o),hex(v)) for a,o,v in s402]==
   [('0x7be7df','0x784','0x7c4260'),('0x7be7e9','0x788','0x7c43a0'),('0x7be7f8','0x784','0x7c6d40'),('0x7be811','0x788','0x7c57d0'),('0x7be820','0x788','0x7c53a0')],
   [(hex(a),hex(o),hex(v)) for a,o,v in s402])
ck('S2-4 0x404 支 imm 写 9 处', [(hex(a),hex(o),hex(v)) for a,o,v in s404]==
   [('0x7be741','0x784','0x7c3d60'),('0x7be74b','0x788','0x7c3eb0'),('0x7be75a','0x784','0x7c6fc8'),('0x7be764','0x788','0x7c39c0'),('0x7be773','0x784','0x7c6dd6'),('0x7be78c','0x788','0x7c4b80'),('0x7be79f','0x788','0x7c4f90'),('0x7be7ae','0x788','0x7c4730'),('0x7be7c1','0x784','0x7c6e94')],
   [(hex(a),hex(o),hex(v)) for a,o,v in s404])
u784={v for a,o,v in s402+s404 if o==0x784}; u788={v for a,o,v in s402+s404 if o==0x788}
ck('S2-5 两槽唯一目标 6+8=14', len(u784)==6 and len(u788)==8 and len(u784|u788)==14, (len(u784),len(u788)))
ck('S2-6 两槽交集空（不含占位器 0x7bf220）', not (u784 & u788) and 0x7bf220 not in (u784|u788), sorted(hex(x) for x in u784&u788))
# ================= S3 =================
sel=[(i.address,i.op_str) for i in b402+b404 if '+ 0x108]' in i.op_str]
ea=[(i.address,i.op_str) for i in b402+b404 if '+ 0xea]' in i.op_str]
ck('S3-1 两支各读 byte[+0x108]（0x7be7d0 / 0x7be72a）', [a for a,_ in sel]==[0x7be7d0,0x7be72a], [hex(a) for a,_ in sel])
ck('S3-2 两支各读 byte[+0xea]（0x7be802 / 0x7be77d）', sorted(a for a,_ in ea)==[0x7be77d,0x7be802], [hex(a) for a,_ in ea])
t4=[i.address for i in b402+b404 if i.mnemonic=='test' and i.op_str=='cl, 4']
ck('S3-3 两支各 test cl,4（0x7be808 / 0x7be783）', sorted(t4)==[0x7be783,0x7be808], [hex(a) for a in t4])
# ================= S4 =================
def cluster(lo,hi,pats):
    res={p:[] for p in pats}; off=lo
    while off<hi:
        term=min(hi,off+0x10000)
        for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
            for p in pats:
                if p in op: res[p].append((a,mn,op))
        off=term
    return res
C=cluster(0x7be400,0x7c4000,['+ 0x6c4]','+ 0x6c8]','+ 0x6cc]'])
k4=C['+ 0x6c4]']; k8=C['+ 0x6c8]']; kc=C['+ 0x6cc]']
ck('S4-1 簇内 +0x6c4 恰 3 条', [x[0] for x in k4]==[0x7be689,0x7be6a1,0x7be988], [hex(x[0]) for x in k4])
ck('S4-2 簇内 +0x6c8 恰 2 条', [x[0] for x in k8]==[0x7be6ac,0x7be98e], [hex(x[0]) for x in k8])
ck('S4-3 簇内 +0x6cc 恰 1 条且是写、无读者', len(kc)==1 and kc[0][0]==0x7be6b2 and kc[0][2].startswith('dword ptr [esi + 0x6cc],'), kc)
# ================= S5 =================
b940=body(0x7be940)
ck('S5-1 0x7be940 体 90 条 [0x7be940,0x7bea33)', len(b940)==90 and b940[-1].address+b940[-1].size==0x7bea33, len(b940))
by={i.address:i for i in b940}
ck('S5-2 槽对读取 +0x6c4/+0x6c8 在 0x7be988/0x7be98e',
   '0x7be988'=='0x7be988' and by[0x7be988].op_str=='ecx, dword ptr [esi + 0x6c4]' and by[0x7be98e].op_str=='edx, dword ptr [esi + 0x6c8]',
   (by[0x7be988].op_str,by[0x7be98e].op_str))
ck('S5-3 栈溢出对 0x7be9a2[esp+0x18]=ecx / 0x7be9a6[esp+0x14]=edx',
   by[0x7be9a2].op_str=='dword ptr [esp + 0x18], ecx' and by[0x7be9a6].op_str=='dword ptr [esp + 0x14], edx',
   (by[0x7be9a2].op_str,by[0x7be9a6].op_str))
ck('S5-4 回读 0x7be9e6[esp+0x24]->edx / 0x7be9ea[esp+0x28]->ecx',
   by[0x7be9e6].op_str=='edx, dword ptr [esp + 0x24]' and by[0x7be9ea].op_str=='ecx, dword ptr [esp + 0x28]',
   (by[0x7be9e6].op_str,by[0x7be9ea].op_str))
push=[(i.address,i.op_str) for i in b940 if i.mnemonic=='push' and 0x7be9f9<=i.address<=0x7bea04]
ck('S5-5 六参压栈序列 eax,edx,ecx,edi,ebp,ebx', push==[(0x7be9ff,'eax'),(0x7bea00,'edx'),(0x7bea01,'ecx'),(0x7bea02,'edi'),(0x7bea03,'ebp'),(0x7bea04,'ebx')], push)
ck('S5-6 0x7be9f9 先 mov eax,[esi+0x1ac]', by[0x7be9f9].op_str=='eax, dword ptr [esi + 0x1ac]', by[0x7be9f9].op_str)
ck('S5-7 0x7bea18 add esp,0x18 消费 6 参', by[0x7bea18].op_str=='esp, 0x18', by[0x7bea18].op_str)
ck('S5-8 二选一 0x7bea05 jne + 0x7bea07/0x7bea0f 两槽调用',
   by[0x7bea05].op_str=='0x7bea0f' and by[0x7bea07].op_str=='dword ptr [esi + 0x784]' and by[0x7bea0f].op_str=='dword ptr [esi + 0x788]',
   (by[0x7bea07].op_str,by[0x7bea0f].op_str))
# ================= S6 =================
b7bd=body(0x7bd6b0)
b7={i.address:i for i in b7bd if 0x7bda30<=i.address<=0x7bda80}
ck('S6-1 0x7bda37 [+0x770]=0x3fc', b7[0x7bda37].op_str=='dword ptr [esi + 0x770], 0x3fc', b7[0x7bda37].op_str)
ck('S6-2 除法链 word[+0xee]/byte[+0xf2] -> idiv 0x7bda53',
   b7[0x7bda41].op_str=='ax, word ptr [esi + 0xee]' and b7[0x7bda4a].op_str=='cl, byte ptr [esi + 0xf2]' and b7[0x7bda53].mnemonic=='idiv',
   (b7[0x7bda41].op_str,b7[0x7bda4a].op_str,b7[0x7bda53].op_str))
ck('S6-3 除法链 word[+0xf0]/byte[+0xf3] -> idiv ebx 0x7bda67',
   b7[0x7bda55].op_str=='bl, byte ptr [esi + 0xf3]' and b7[0x7bda5f].op_str=='ax, word ptr [esi + 0xf0]' and b7[0x7bda67].mnemonic=='idiv',
   (b7[0x7bda55].op_str,b7[0x7bda5f].op_str,b7[0x7bda67].op_str))
ck('S6-4 imul 0x7bda6b + lea [ecx+ecx+4] + and 0xfffffffc + 写 [+0x778]',
   b7[0x7bda6b].mnemonic=='imul' and b7[0x7bda6e].op_str=='ecx, [ecx + ecx + 4]' and b7[0x7bda72].op_str=='ecx, 0xfffffffc' and b7[0x7bda75].op_str=='dword ptr [esi + 0x778], ecx',
   (b7[0x7bda6e].op_str,b7[0x7bda72].op_str,b7[0x7bda75].op_str))
# ================= S7 =================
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
ck('S7-3 三宿主体内 vftable 立即数安装数 0/0/0', (len(vtimm(h1)),len(vtimm(h2)),len(vtimm(h3)))==(0,0,0), (len(vtimm(h1)),len(vtimm(h2)),len(vtimm(h3))))
def dwref(f):
    n=0
    for sn in ('.rdata','.data'):
        s=P.B[sn]; k=s['rawsize']//4
        w=struct.unpack_from('<%dI'%k,P.RAW,s['rawptr'])
        n+=sum(1 for x in w if x==f)
    return n
ck('S7-4 0x408080 / 0x407860 在 .rdata+.data 的 dword 引用数 0/0', dwref(0x408080)==0 and dwref(0x407860)==0, (dwref(0x408080),dwref(0x407860)))
ck('S7-5 正控 0x7f47d0 被引用（COL 前置 dword）>=1', dwref(0x7fa590)>=1, dwref(0x7fa590))
ck('S7-6 0x720590 体内 push 0x844760 且该串为 Themes', any(i.op_str=='0x844760' for i in h1) and P.cstr(0x844760,10)==b'Themes', P.cstr(0x844760,10))
ck('S7-7 三处 0x408080 调用前均有 call 0x407860（0x72072b/0x7522fb/0x752ae6）',
   all(b'\xe8' in P.RAW[P.r2o(a):P.r2o(a)+1] for a in (0x72072b,0x7522fb,0x752ae6)) and
   all((0x72072b+5+struct.unpack('<i',P.RAW[P.r2o(a)+1:P.r2o(a)+5])[0])==0x407860 for a in (0x72072b,0x7522fb,0x752ae6)),
   [(hex(a),hex(a+5+struct.unpack('<i',P.RAW[P.r2o(a)+1:P.r2o(a)+5])[0])) for a in (0x72072b,0x7522fb,0x752ae6)])
# ================= S8 =================
b25=body(0x6f1090); b26=body(0x6f1550)
def sites(bl,d): return [(i.address,i.mnemonic,i.op_str) for i in bl if '+ 0x%x]'%d in i.op_str]
ck('S8-1 槽[25] 体 336 条 [0x6f1090,0x6f1542)', len(b25)==336 and b25[-1].address+b25[-1].size==0x6f1542, len(b25))
ck('S8-2 槽[26] 体 247 条 [0x6f1550,0x6f1861)', len(b26)==247 and b26[-1].address+b26[-1].size==0x6f1861, len(b26))
ck('S8-3 槽[25] +0xf5 站 2 条(0x6f13f3 读/0x6f141a 写)', [(a,m) for a,m,_ in sites(b25,0xf5)]==[(0x6f13f3,'mov'),(0x6f141a,'mov')], [hex(a) for a,_,_ in sites(b25,0xf5)])
ck('S8-4 槽[26] +0xf5 站 1 条(0x6f1792 读)', [a for a,_,_ in sites(b26,0xf5)]==[0x6f1792], [hex(a) for a,_,_ in sites(b26,0xf5)])
ck('S8-5 两槽对 +0xf0 均 0 站点', sites(b25,0xf0)==[] and sites(b26,0xf0)==[], (len(sites(b25,0xf0)),len(sites(b26,0xf0))))
ck('S8-6 0x6f141a 的 INI 键串 0x842fac = AreTeamMembersRecruitable', P.cstr(0x842fac,40)==b'AreTeamMembersRecruitable', P.cstr(0x842fac,40))
bc=body(0x6f06e0)
ck('S8-7 ctor 体内 +0xf0 与 +0xf5 均写 al（同一源寄存器）',
   [ (i.address,i.op_str) for i in bc if '+ 0xf0]' in i.op_str or '+ 0xf5]' in i.op_str]==[(0x6f07cd,'byte ptr [esi + 0xf0], al'),(0x6f07eb,'byte ptr [esi + 0xf5], al')],
   [(hex(i.address),i.op_str) for i in bc if '+ 0xf0]' in i.op_str or '+ 0xf5]' in i.op_str])
ck('S8-8 ctor dword[+0xec]=9 覆盖 +0xed/+0xee/+0xef（word[+0xee] 初值 0）',
   any(i.address==0x6f07c3 and i.op_str=='dword ptr [esi + 0xec], 9' for i in bc), [i.op_str for i in bc if i.address==0x6f07c3])
# ================= S9 反控 =================
N1=cluster(0x7be400,0x7c4000,['+ 0x6d4]'])
n1v=N1['+ 0x6d4]']
ck('S9-1 反控 簇内 +0x6d4 命中 0（对照 6）', len(n1v)==0, len(n1v))
Z=cluster(0x500000,0x501000,['+ 0x6c4]','+ 0x6c8]','+ 0x6cc]'])
ck('S9-2 反控 无关簇 [0x500000,0x501000) 三偏移合计 0', sum(len(v) for v in Z.values())==0, sum(len(v) for v in Z.values()))
bb=body(0x7be672)
ck('S9-3 反控 body(0x7be672) 起点 0x7be672 且条数 105 != 106', bb[0].address==0x7be672 and len(bb)==105, (hex(bb[0].address),len(bb)))
W=cluster(T0,T0+0x10000,['+ 0x6cc]'])
wv=W['+ 0x6cc]']
ck('S9-4 反控 首 64KB 内 +0x6cc 命中 0（簇内 1）', len(wv)==0, len(wv))
print('----')
print('ASSERT_TOTAL=%d FAIL=%d'%(NA,len(fails)))
print('FAILS=',fails)
