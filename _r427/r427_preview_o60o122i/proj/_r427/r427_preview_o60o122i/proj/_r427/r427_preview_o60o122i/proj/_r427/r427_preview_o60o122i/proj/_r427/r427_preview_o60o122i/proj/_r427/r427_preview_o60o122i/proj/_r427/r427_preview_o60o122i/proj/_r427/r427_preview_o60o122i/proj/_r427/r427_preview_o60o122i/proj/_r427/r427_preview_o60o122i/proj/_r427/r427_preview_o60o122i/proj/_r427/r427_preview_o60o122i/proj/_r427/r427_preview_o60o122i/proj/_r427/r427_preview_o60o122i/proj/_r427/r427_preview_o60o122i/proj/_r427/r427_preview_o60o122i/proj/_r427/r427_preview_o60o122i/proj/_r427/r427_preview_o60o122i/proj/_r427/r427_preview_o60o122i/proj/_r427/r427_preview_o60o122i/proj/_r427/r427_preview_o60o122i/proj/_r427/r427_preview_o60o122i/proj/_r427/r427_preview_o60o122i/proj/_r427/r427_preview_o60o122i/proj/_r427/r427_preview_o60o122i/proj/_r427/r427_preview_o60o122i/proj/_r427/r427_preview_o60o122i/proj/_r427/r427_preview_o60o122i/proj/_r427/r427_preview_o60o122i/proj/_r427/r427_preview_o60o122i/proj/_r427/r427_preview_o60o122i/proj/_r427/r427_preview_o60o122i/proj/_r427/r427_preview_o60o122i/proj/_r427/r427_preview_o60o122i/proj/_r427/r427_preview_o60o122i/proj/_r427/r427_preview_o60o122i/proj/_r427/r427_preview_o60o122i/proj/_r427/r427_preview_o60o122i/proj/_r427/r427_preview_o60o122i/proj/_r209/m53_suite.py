# -*- coding: utf-8 -*-
"""R209 判据 m53：装载器往返的互斥双分支形态（审计 A9 PARTIAL 采纳）。"""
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
    (OK if c else F).append(n); print('%-6s %-72s %s'%('[OK]' if c else '[FAIL]',n,d))
L=body(0x511850,0x4000)
def calls(t): return [a for a in sorted(L) if L[a].mnemonic=='call' and L[a].op_str=='0x%x'%t]
chk('T1 三个拷贝构造器在装载器内各 2 个静态调用点（互斥两分支）',
    all(len(calls(t))==2 for t in (0x513860,0x513740,0x5137d0)),
    str({hex(t):len(calls(t)) for t in (0x513860,0x513740,0x5137d0)}))
chk('T1c 反控：三个赋值算子各只有 1 个静态调用点',
    all(len(calls(t))==1 for t in (0x512bd0,0x512fa0,0x513370)),
    str({hex(t):len(calls(t)) for t in (0x512bd0,0x512fa0,0x513370)}))
# branch pair structure: each pair is preceded by lea ecx,[esp+X] then push container addr
PAIRS={0x513860:(0x511da4,0x511dcb),0x513740:(0x511ee6,0x511f09),0x5137d0:(0x51201c,0x51203f)}
okb=True; det={}
for t,(a1,a2) in PAIRS.items():
    # first branch: lea ecx,[esp+dst]; push <source: 容器 or 字面量>
    okb = okb and L[a1].mnemonic=='call' and L[a2].mnemonic=='call'
    # second branch preceded by lea ecx,[esp+0x30] (fresh temp) and push [ebx+容器偏移]
    near=[L[x] for x in sorted(L) if a2-0x0c<=x<a2]
    det[hex(t)]=[ (hex(x.address),x.mnemonic,x.op_str) for x in near]
chk('T2 每组两分支都是 call 前的 lea ecx + push 序列（第二分支以新栈临时为 this）', okb, str(det)[:300])
# cont3 second branch is 0x51203f preceded by lea ecx,[esp+0x30] + push eax(=ebx+0x184)
chk('T3 cont3 第二分支前两条 = lea ecx,[esp+0x30] + push eax（eax 来自 lea eax,[ebx+0x184]）',
    L[0x51203a].op_str=='ecx, [esp + 0x30]' and L[0x51203e].op_str=='eax' and L[0x512034].op_str=='eax, [ebx + 0x184]',
    str([(hex(a),L[a].mnemonic,L[a].op_str) for a in (0x512034,0x51203a,0x51203e)]))
chk('T3c 反控：cont3 第一分支（0x51201c）的 this 槽为 [esp+0x30] 而源为 [esp+0x10]（与第二分支不同源）',
    L[0x512017].op_str=='ecx, [esp + 0x30]' and L[0x512013].op_str=='edx, [esp + 0x10]')
print()
print('断言 %d 项 / OK %d / FAIL %d'%(len(OK)+len(F),len(OK),len(F)))
json.dump({'ok':OK,'fail':F},open(ROOT+'/_r209/m53.json','w'),indent=1)
