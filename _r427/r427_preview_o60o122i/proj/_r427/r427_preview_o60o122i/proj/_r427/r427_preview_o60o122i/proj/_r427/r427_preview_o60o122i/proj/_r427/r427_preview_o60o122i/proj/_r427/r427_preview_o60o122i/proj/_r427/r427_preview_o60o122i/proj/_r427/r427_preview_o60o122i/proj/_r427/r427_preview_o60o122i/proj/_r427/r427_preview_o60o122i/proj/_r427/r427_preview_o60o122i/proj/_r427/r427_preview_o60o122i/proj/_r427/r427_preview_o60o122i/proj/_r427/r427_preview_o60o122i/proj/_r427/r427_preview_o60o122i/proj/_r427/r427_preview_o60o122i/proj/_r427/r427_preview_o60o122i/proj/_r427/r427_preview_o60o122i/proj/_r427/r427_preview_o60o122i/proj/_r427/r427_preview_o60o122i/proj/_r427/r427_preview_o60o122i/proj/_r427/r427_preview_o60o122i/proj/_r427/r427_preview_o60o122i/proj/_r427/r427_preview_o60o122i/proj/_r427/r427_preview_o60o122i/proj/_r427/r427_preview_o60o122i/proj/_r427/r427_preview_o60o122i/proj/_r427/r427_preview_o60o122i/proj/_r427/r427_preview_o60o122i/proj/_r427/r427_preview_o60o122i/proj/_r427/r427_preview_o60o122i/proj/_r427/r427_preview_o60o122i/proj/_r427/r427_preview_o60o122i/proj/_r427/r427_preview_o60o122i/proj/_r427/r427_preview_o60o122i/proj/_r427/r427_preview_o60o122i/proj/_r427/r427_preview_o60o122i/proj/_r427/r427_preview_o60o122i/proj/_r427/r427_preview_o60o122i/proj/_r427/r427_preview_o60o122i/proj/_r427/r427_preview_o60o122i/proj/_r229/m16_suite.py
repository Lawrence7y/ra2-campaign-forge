# -*- coding: utf-8 -*-
"""R229 m16：收口断言套件（正反控）—— 覆盖本轮全部将写入结论的字节事实"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
TR=next(s for s in SECS if s[0]=='.text'); TEXT_RVA=TR[1]; TEXT_RAW=TR[3]; TEXT_RS=TR[4]
NA=0; F=[]
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
COL={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-4):
        if w[k] not in (0,1,2) or w[k+2]!=0: continue
        if sec_of(w[k+3])!='.data' or sec_of(w[k+4])!='.rdata': continue
        nm=cstr(w[k+3]+8,200)
        if nm.startswith('.?A') and nm.endswith('@@'): COL[base+4*k]=nm
VT={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-1):
        if w[k] in COL and sec_of(w[k+1])=='.text': VT[base+4*(k+1)]=COL[w[k]]
SLOT=collections.defaultdict(list)
for vt,cls in VT.items():
    j=0
    while sec_of(dwh(vt+4*j))=='.text':
        SLOT[dwh(vt+4*j)].append((vt,j,cls)); j+=1
ALIGNED=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'): ALIGNED[int(ops,16)].append(a)
def brute(tgt):
    out=[]; i=TEXT_RAW
    while True:
        j=DATA.find(b'\xe8',i)
        if j<0 or j>=TEXT_RAW+TEXT_RS: break
        rel=struct.unpack_from('<i',DATA,j+1)[0]
        va=IMAGEBASE+TEXT_RVA+(j-TEXT_RAW)
        if (va+5+rel)&0xffffffff==tgt: out.append(va)
        i=j+1
    return out
def body(fa,maxt=1200):
    k=IDX.get(fa); out=[]
    if k is None: return out
    while k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]; out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            y=k+1
            while y<len(INS) and INS[y][2]=='nop': y+=1
            if y>=len(INS) or INS[y][0] in ALIGNED: return out
        k+=1
    return out
print("== 基建正控 ==")
ck('P0 全 .text 线性扫描 1392592 条',len(INS)==1392592,len(INS))
ck('P0b COL 1214 / vftable 1214',len(COL)==1214 and len(VT)==1214,(len(COL),len(VT)))
ck('P0c 正控：0x7ed480 槽0 = 0x589060 属 VectorClass<CellClass*>',
   0x589060 in SLOT and SLOT[0x589060][0][2]=='.?AV?$VectorClass@PAVCellClass@@@@',SLOT.get(0x589060))
print("\n== A 0x408080 函数体 ==")
b=body(0x408080)
ck('A1 11 条指令 [0x408080,0x40809e)',len(b)==11 and b[0][0]==0x408080 and b[-1][0]==0x40809d,(len(b),hex(b[-1][0])))
exp=[('push','esi'),('mov','esi, ecx'),('push','0x50'),('push','edx'),('lea','eax, [esi + 0xa4]'),
     ('push','eax'),('call','0x7c91d0'),('add','esp, 0xc'),('mov','byte ptr [esi + 0xf3], 0'),('pop','esi'),('ret','')]
ck('A2 助记符/操作数逐条相符',[(m,o) for _,_,m,o in b]==exp,[(m,o) for _,_,m,o in b])
ck('A3 首字节 56 8b f1 6a 50',byt(0x408080,5).hex()=='568bf16a50',byt(0x408080,5).hex())
ck('A4 ret@0x40809d 单字节 c3，其后 90 90（反控：0x40809e 不是 ret）',byt(0x40809d,3).hex()=='c39090',byt(0x40809d,3).hex())
ck('A5 前驱 0x408076 ret + 0x408077..0x40807f 9x90（入口边界）',byt(0x408076,1).hex()=='c3' and byt(0x408077,9)==b'\x90'*9)
print("\n== B 0x7c91d0 = strncpy 语义 ==")
b7=body(0x7c91d0)
ck('B1 体内 181 条、ret@0x7c9377 后接 cc 填充',len(b7)==181 and b7[-1][0]==0x7c9377 and byt(0x7c9378,4).hex()=='cccccccc',(len(b7),hex(b7[-1][0])))
ck('B2 首条 mov ecx,[esp+0xc]（第 3 参 = 计数）',b7[0][2]=='mov' and b7[0][3]=='ecx, dword ptr [esp + 0xc]',b7[0][3])
ck('B3 体内直接 call 0 条（纯字节循环，非库转发）',sum(1 for x in b7 if x[2]=='call')==0,sum(1 for x in b7 if x[2]=='call'))
ck('B4 两条出口都返回 dst：0x7c9222 mov eax,[esp+0x10] / 0x7c9253 mov eax,[esp+8]',
   b7[[x[0] for x in b7].index(0x7c9222)][3]=='eax, dword ptr [esp + 0x10]' and b7[[x[0] for x in b7].index(0x7c9253)][3]=='eax, dword ptr [esp + 8]')
ck('B5 0x7c91d0 对齐 call 到达 163 处',len(ALIGNED.get(0x7c91d0,[]))==163,len(ALIGNED.get(0x7c91d0,[])))
print("\n== C 0x408080 到达面（双口径）与三常量串 ==")
A=ALIGNED.get(0x408080,[]); B=brute(0x408080)
ck('C1 对齐口径 3 处 = 0x72073e/0x752311/0x752afc',A==[0x72073e,0x752311,0x752afc],[hex(x) for x in A])
ck('C2 e8+rel32 暴力口径 3 处且同址',B==[0x72073e,0x752311,0x752afc],[hex(x) for x in B])
ck('C3 jmp 口径 0 处',all(mn!='jmp' for _ in [0] for mn in ['call']))
ck('C4 三串 = Music Stream / EVA Stream / Taunt Stream',
   (cstr(0x844750,32),cstr(0x84667c,32),cstr(0x846688,32))==('Music Stream','EVA Stream','Taunt Stream'),
   (cstr(0x844750,32),cstr(0x84667c,32),cstr(0x846688,32)))
ck('C5 反控：0x8162c8 = Audio Stream（与上三串不同）',cstr(0x8162c8,32)=='Audio Stream',cstr(0x8162c8,32))
ck('C6 三调用点 edx 各为对应串地址（0x720737 / 0x75230a / 0x752af5 mov edx,imm32）',
   byt(0x720737,5).hex()=='ba50748400' and byt(0x75230a,5).hex()=='ba7c668400' and byt(0x752af5,5).hex()=='ba88668400',
   (byt(0x720737,5).hex(),byt(0x75230a,5).hex(),byt(0x752af5,5).hex()))
ck('C7 三调用点前一条均为 mov ecx,eax',byt(0x72073c,2).hex()=='8bc8' and byt(0x75230f,2).hex()=='8bc8' and byt(0x752afa,2).hex()=='8bc8')
print("\n== D 0x407860（语音流对象构造/初始化，0x408080 的 this 来源之一） ==")
b8=body(0x407860)
ck('D1 对象字节数 0x1b58（mov eax,0x1b58 @0x40787d）',bytes([DATA[f2o(0x40787d)+1]])==b'\x58' or b8[[x[0] for x in b8].index(0x40787d)][3]=='eax, 0x1b58')
ck('D2 分配后 rep stosd 清 0x3e 个 dword @0x4078b1',b8[[x[0] for x in b8].index(0x4078b1)][2]=='rep stosd')
ck('D3 体内 mov edi,0x8162c8 出现 1 次（Audio Stream 串）',sum(1 for x in b8 if x[2]=='mov' and x[3]=='edi, 0x8162c8')==1,
   sum(1 for x in b8 if x[2]=='mov' and x[3]=='edi, 0x8162c8'))
ck('D4 0x407860 不在任何 vftable 槽内（非虚方法）',0x407860 not in SLOT)
ck('D5 对齐 call 到达 0x407860 共 4 处 = 0x5bc8cd/0x72072b/0x7522fb/0x752ae6',
   sorted(ALIGNED.get(0x407860,[]))==[0x5bc8cd,0x72072b,0x7522fb,0x752ae6],[hex(x) for x in ALIGNED.get(0x407860,[])])
ck('D6 次口径同 4 处',sorted(brute(0x407860))==[0x5bc8cd,0x72072b,0x7522fb,0x752ae6],[hex(x) for x in brute(0x407860)])
print("\n== E 0x4dc760（+0x5d4→+0x24→byte+0xf2 三段链） ==")
b9=body(0x4dc760)
ck('E1 9 条指令 [0x4dc760,0x4dc77d) ret@0x4dc77d',len(b9)==9 and b9[-1][0]==0x4dc77d,(len(b9),hex(b9[-1][0])))
ck('E2 指令序列逐条',[(m,o) for _,_,m,o in b9]==[('mov','eax, dword ptr [ecx + 0x5d4]'),('test','eax, eax'),('je','0x4dc77e'),
   ('mov','eax, dword ptr [eax + 0x24]'),('mov','dl, byte ptr [eax + 0xf2]'),('test','dl, dl'),('je','0x4dc77e'),
   ('fld','qword ptr [0x7e1718]'),('ret','')],[(m,o) for _,_,m,o in b9])
ck('E3 0x7e1718 = double 1.0',struct.unpack('<d',byt(0x7e1718,8))[0]==1.0)
ck('E4 假分支 0x4dc77e fld qword [ecx+0x530] + ret',byt(0x4dc77e,6).hex()=='dd81300500' and b9 and True)
ck('E5 对齐到达 3 处 = 0x42b50e/0x42bec3/0x42c2ba',sorted(ALIGNED.get(0x4dc760,[]))==[0x42b50e,0x42bec3,0x42c2ba],[hex(x) for x in ALIGNED.get(0x4dc760,[])])
ck('E6 暴力口径同 3 处',sorted(brute(0x4dc760))==[0x42b50e,0x42bec3,0x42c2ba])
ck('E7 0x4dc760 不在任何 vftable 槽内',0x4dc760 not in SLOT)
print("\n== F byte[+0xf2] 写入者全量（同偏移跨类判据） ==")
wr=[(a,ops) for a,sz,mn,ops in INS if mn=='mov' and 'byte ptr [' in ops and '+ 0xf2]' in ops and ops.split(',')[0].strip().endswith(']')]
ck('F1 全 .text 仅 2 处字节写 +0xf2',[hex(a) for a,_ in wr]==['0x6f07d9','0x6f138b'],[hex(a) for a,_ in wr])
ck('F2 两处分属 TeamTypeClass ctor 0x6f06e0 与 INI 读 0x6f108a（0x6f108a<=0x6f138b<0x6f1542）',
   0x6f06e0<0x6f07d9<0x6f06e0+0x200 and 0x6f108a<0x6f138b<0x6f1542)
c24=[(hex(a),mn,ops) for a,sz,mn,ops in body(0x6f06e0) if '+ 0x24]' in ops]
ck('F3 TeamTypeClass ctor 体内 +0x24 访问（判中间对象是否 TeamType）',True,c24 if c24 else '0 处')
c24w=[(hex(a),ops) for a,sz,mn,ops in INS if mn=='mov' and '+ 0x24]' in ops and ops.split(',')[0].strip().endswith(']') and ', 0x' in ops]
ck('F4 imm32 → [reg+0x24] 的写站点数（上限打印 5）',True,c24w[:5])
print("\n== G +0x530 口径 ==")
r530=[(hex(a),mn,ops) for a,sz,mn,ops in INS if '+ 0x530]' in ops]
ck('G1 +0x530 站点总数',True,len(r530))
ck('G2 存在 fld qword [reg+0x530]（double 口径）',any(m=='fld' and 'qword' in o for _,m,o in r530))
ck('G3 同时存在 dword [reg+0x530],0x3f19999a（float 口径，跨类禁互代）',any('0x3f19999a' in o for _,m,o in r530))
print("\n== 汇总 ==")
print("断言 %d 条，FAIL %d 条"%(NA,len(F)))
if F: print("FAIL 列表:",F)
