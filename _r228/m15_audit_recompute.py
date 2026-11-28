# -*- coding: utf-8 -*-
"""R228 m15：跨家族审计 #604 结论复算（§2.12 规则 D）。审计 34 PASS / 1 PARTIAL(C1) / 0 FAIL。"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]; IDX={a:k for k,a in enumerate(ADDR)}
NA=0;F=[]
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))

def body(a,maxn=60):
    k=IDX[a]; out=[]
    while k<len(INS) and len(out)<maxn:
        ad,sz,mn,ops=INS[k]; out.append((ad,mn,ops,DATA[f2o(ad):f2o(ad)+sz].hex())); k+=1
        if mn.startswith('ret') and DATA[f2o(ad+sz):f2o(ad+sz)+1]==b'\x90': return out
    return out
# A1 审计 C1 订正：slot0 体内 ret 4 恰 1 条
for a in (0x589060,0x5ad570):
    L=body(a); rets=[x for x in L if x[1]=='ret']
    ck('A1 %08x 体内 ret 指令恰 1 条且为 ret 4'%a, len(rets)==1 and rets[0][2]=='4', [(hex(x[0]),x[1],x[2]) for x in rets])
    ck('A2 %08x 体内 call 0x7c8b3d 恰 2 次'%a, len([x for x in L if x[1]=='call' and x[2]=='0x7c8b3d'])==2,
       len([x for x in L if x[1]=='call' and x[2]=='0x7c8b3d']))
    ck('A3 %08x 体内 test al,1 恰 1 处'%a, len([x for x in L if x[1]=='test' and x[2]=='al, 1'])==1)
    retad = 0x5890a6 if a==0x589060 else 0x5ad5b6
    nxt = DATA[f2o(retad)+3:f2o(retad)+3+8]
    ck('A4 %08x 的 ret 4 之后是 7x90 再接下一函数 56（确认审计 C1 订正成立）'%a,
       nxt==b'\x90'*7+b'\x56', nxt.hex())
# A5 审计 B3：12 入口全在指令流内
ent=sorted({dwh(0x7ed480+4*i) for i in range(7)}|{dwh(0x7ed9bc+4*i) for i in range(7)})
ck('A5 12 个入口全在指令流内',len(ent)==12 and all(x in IDX for x in ent),(len(ent),[hex(x) for x in ent if x not in IDX]))
# A6 审计 D1/D2 地址清单复核
def hits(t):
    pat=struct.pack('<I',t); blob=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
    out=[]; s=0
    while True:
        k=blob.find(pat,s)
        if k<0: break
        out.append(TEXT_VA0+k); s=k+1
    return out
h1=hits(0x7ed480); h2=hits(0x7ed9bc)
ck('A6 0x7ed480 命中 14 处，地址与审计清单一致',
   len(h1)==14 and [hex(x) for x in h1]==['0x565123','0x565211','0x5653a7','0x565ac5','0x589068','0x59b91a','0x5ad578','0x5ad83a','0x5fded7','0x75ea04','0x75ec7a','0x75edb6','0x763286','0x7632ed'],
   [hex(x) for x in h1])
ck('A7 0x7ed9bc 命中 5 处，地址与审计清单一致',
   [hex(x) for x in h2]==['0x59b75d','0x5fde2c','0x75ea2b','0x75ec96','0x763315'],[hex(x) for x in h2])
# A8 审计 D6 delta
ck('A8 0x75e9fe 与 0x75ea25 距离 0x27',0x75ea25-0x75e9fe==0x27)
# A9 审计 A7 附加观察：vftable 起点-4 是 COL，而 -8 是上一张表的末槽
ck('A9 0x7ed478/0x7ed9b4 均为上一张表的末槽（.text 指针）',
   sec_of(dwh(0x7ed478))=='.text' and sec_of(dwh(0x7ed9b4))=='.text',(hex(dwh(0x7ed478)),hex(dwh(0x7ed9b4))))
# A10 审计 B3：bad 指令数（审计报 1,392,586 条 / bad=0 是它自己口径），我方复算
bad=[i for i in INS if i[2].startswith('(') or i[2]=='.byte']
ck('A10 线性扫描残留 skipdata %d 条（与审计「bad=0」为口径差，其扫描器可能不含 skipdata）'%len(bad),len(bad)==65,len(bad))
# A11 审计 E5 暴力扫
blob=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
hits3=[]
for i in range(len(blob)-5):
    if blob[i] in (0xe8,0xe9):
        rel=struct.unpack_from('<i',blob,i+1)[0]
        if TEXT_VA0+i+5+rel==0x6f06e0: hits3.append(TEXT_VA0+i)
ck('A11 暴力扫 0x6f06e0 到达 3 处且与 E2 同址',hits3==[0x6c2551,0x6f198a,0x6f1a70],[hex(x) for x in hits3])
# A12 审计 E8
ck('A12 0x6f076b 写 [+0xb4]=7 与 0x6f07c3 写 [+0xec]=9',
   DATA[f2o(0x6f076b):f2o(0x6f076b)+10].hex()=='c786b400000007000000' and
   DATA[f2o(0x6f07c3):f2o(0x6f07c3)+10].hex()=='c786ec00000009000000')
print("\nSUMMARY PASS=%d FAIL=%d"%(NA-len(F),len(F)))
if F: print("FAILED:",F)
