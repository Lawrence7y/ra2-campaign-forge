# -*- coding: utf-8 -*-
"""R209 判据 m52：跨家族审计采纳项复算（5 条订正全部由主会话独立复算）。
审计 #641 判 FALSE/PARTIAL 的 A5/A7/A10/A11/A13/A14/A18 七项，逐项给出主会话实测值。"""
import sys, re, json
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(entry,cap=0x4000):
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
OK=[];F=[]
def chk(n,c,d=''):
    (OK if c else F).append(n); print('%-6s %-70s %s'%('[OK]' if c else '[FAIL]',n,d))
print('=== 采纳项 1（审计 A5 FALSE）：0x7c8e17 是 1 参包装，内部以 (size,1) 两参调 0x7c9442 ===')
n=body(0x7c8e17); ks=sorted(n)
seq=[(n[a].mnemonic,n[a].op_str) for a in ks]
chk('A1 0x7c8e17 体 6 条 push 1 / push [esp+8] / call 0x7c9442 / pop / pop / ret',
    seq==[('push','1'),('push','dword ptr [esp + 8]'),('call','0x7c9442'),('pop','ecx'),('pop','ecx'),('ret','')], str(seq))
chk('A1c 反控：0x7c9442 体内首两条为 cmp [esp+4],-0x20 / ja（size 上界检查）',
    [ (x.mnemonic,x.op_str) for x in list(md.disasm(P.RAW[P.r2o(0x7c9442):P.r2o(0x7c9442)+16],0x7c9442))[:2]
      ]==[('cmp','dword ptr [esp + 4], -0x20'),('ja','0x7c946b')])
print('=== 采纳项 2（审计 A7 FALSE）：三拷贝构造器真跨度 0x88=136，非 0xc8 ===')
for t in (0x513860,0x513740,0x5137d0):
    b=body(t); ks=sorted(b); span=b[ks[-1]].address+b[ks[-1]].size-ks[0]
    print('  0x%x n=%d span=0x%x'%(t,len(b),span))
chk('A2 三个拷贝构造器跨度均 0x88（自错 E1 订正成立）',
    all((lambda b: b[sorted(b)[-1]].address+b[sorted(b)[-1]].size-sorted(b)[0])(body(t))==0x88 for t in (0x513860,0x513740,0x5137d0)))
chk('A2c 反控：断言 0xc8 对三者应全 FAIL',
    not all((lambda b: b[sorted(b)[-1]].address+b[sorted(b)[-1]].size-sorted(b)[0])(body(t))==0xc8 for t in (0x513860,0x513740,0x5137d0)))
print('=== 采纳项 3（审计 A10 PARTIAL）：cont2/cont3 的 +0x18 源是 [esp+0x48]，不是 [esp+0x28] ===')
L=body(0x511850,0x4000)
SRC={0x511df2:'ecx, dword ptr [esp + 0x28]',0x511f28:'ecx, dword ptr [esp + 0x48]',0x51205e:'ecx, dword ptr [esp + 0x48]'}
chk('A3 三处 +0x18 回填的源槽实测 = 0x28 / 0x48 / 0x48',
    all(L[a].op_str==s for a,s in SRC.items()), str({hex(k):L[k].op_str for k in SRC}))
chk('A3c 反控：0x511f28 的源不是 [esp+0x28]', L[0x511f28].op_str!='ecx, dword ptr [esp + 0x28]')
print('=== 采纳项 4（审计 A13 PARTIAL）：三构造器 ret 4，非 ret 0xc ===')
RET={0x41c8b0:0x41c9e5,0x5236a0:0x523976,0x7470d0:0x7472b4}
chk('A4 三构造器唯一 ret 均 c20400（ret 4）',
    all(body(t)[a].bytes.hex()=='c20400' for t,a in RET.items()), str({hex(k):body(k)[v].bytes.hex() for k,v in RET.items()}))
chk('A4c 反控：三者均非 c20c00', all(body(t)[a].bytes.hex()!='c20c00' for t,a in RET.items()))
print('=== 采纳项 5（审计 A14/A18 PARTIAL）：三构造器各装 4 张同族表；slot6 体传 4 参 ===')
def installs(t):
    b=body(t); out=[]
    for a in sorted(b):
        i=b[a]
        if i.mnemonic=='mov' and re.match(r'^dword ptr \[(esi|eax|edi)( \+ (0x[0-9a-f]+|[0-9]+))?\], 0x7',i.op_str):
            out.append((a,i.op_str,int(i.op_str.split(', 0x')[-1],16)))
    return out
INS={t:installs(t) for t in (0x41c8b0,0x5236a0,0x7470d0)}
EXPECT={0x41c8b0:['dword ptr [esi]','dword ptr [eax]','dword ptr [esi + 8]','dword ptr [esi + 0xc]'],
        0x7470d0:['dword ptr [esi]','dword ptr [eax]','dword ptr [esi + 8]','dword ptr [esi + 0xc]']}
chk('A5a 0x41c8b0 / 0x7470d0 各 4 次装表且目标槽位序为 [esi]/[eax]/[esi+8]/[esi+0xc]',
    all([x[1].split(',')[0] for x in INS[t]]==EXPECT[t] for t in EXPECT), str({hex(k):[x[1].split(',')[0] for x in v] for k,v in INS.items()}))
raw5236=[(hex(x[0]),x[1].split(',')[0],hex(x[2])) for x in INS[0x5236a0]]
this4=[x for x in INS[0x5236a0] if x[1].split(',')[0] in ('dword ptr [esi]','dword ptr [eax]','dword ptr [esi + 8]','dword ptr [esi + 0xc]')]
edi2=[x for x in INS[0x5236a0] if x[1].startswith('dword ptr [edi]')]
chk('A5b 0x5236a0 共 7 次装表 = this 侧 4 次（0x7eb610/0x7eb5f4/0x7eb5ec/0x7eb5e4）+ [edi] 侧 3 次(0x7eb6d4 x2 + TypeList<int> 0x7e4dd8 x1)',
    len(INS[0x5236a0])==7 and len(this4)==4 and len(edi2)==3 and
    [x[2] for x in edi2]==[0x7eb6d4,0x7eb6d4,0x7e4dd8], str(raw5236))
S6=body(0x6a48a0)
args=[(hex(a),S6[a].op_str) for a in sorted(S6) if a in (0x6a48c3,0x6a48c9,0x6a48cb,0x6a48cc)]
chk('A5c 0x6a48a0 的 vtable 写回调用传 4 个参数（push 0 / push 4 / push eax / push edi）',
    [S6[a].op_str for a in (0x6a48c3,0x6a48c9,0x6a48cb,0x6a48cc)]==['0','4','eax','edi'], str(args))
chk('A5d 反控：该调用前压栈序列含 push esi（callee-saved）+ 4 实参 = 5 条，参数计数不是 3',
    len([a for a in sorted(S6) if 0x6a48c0<=a<0x6a48d1 and S6[a].mnemonic=='push'])==5)
print()
print('断言 %d 项 / OK %d / FAIL %d'%(len(OK)+len(F),len(OK),len(F)))
json.dump({'ok':OK,'fail':F},open(ROOT+'/_r209/m52.json','w'),indent=1)
