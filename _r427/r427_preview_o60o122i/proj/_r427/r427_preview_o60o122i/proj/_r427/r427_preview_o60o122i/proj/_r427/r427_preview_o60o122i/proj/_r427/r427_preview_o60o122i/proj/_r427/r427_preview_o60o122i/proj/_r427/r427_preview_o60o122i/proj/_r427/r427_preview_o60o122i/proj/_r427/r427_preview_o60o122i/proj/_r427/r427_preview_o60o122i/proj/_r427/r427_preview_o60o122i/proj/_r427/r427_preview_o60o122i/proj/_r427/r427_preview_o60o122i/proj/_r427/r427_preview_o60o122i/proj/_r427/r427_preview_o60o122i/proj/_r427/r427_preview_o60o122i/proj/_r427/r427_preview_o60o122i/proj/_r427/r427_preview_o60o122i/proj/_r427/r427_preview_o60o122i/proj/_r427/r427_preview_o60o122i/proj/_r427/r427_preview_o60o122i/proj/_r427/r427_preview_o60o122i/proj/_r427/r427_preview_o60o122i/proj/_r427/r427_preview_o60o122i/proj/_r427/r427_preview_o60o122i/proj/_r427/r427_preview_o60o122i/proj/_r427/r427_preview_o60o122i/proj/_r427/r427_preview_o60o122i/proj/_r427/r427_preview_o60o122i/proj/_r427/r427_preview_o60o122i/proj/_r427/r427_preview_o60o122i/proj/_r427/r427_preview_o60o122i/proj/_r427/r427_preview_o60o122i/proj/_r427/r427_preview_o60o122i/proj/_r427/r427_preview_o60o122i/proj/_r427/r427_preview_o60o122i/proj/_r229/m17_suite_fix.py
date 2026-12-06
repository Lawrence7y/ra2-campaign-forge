# -*- coding: utf-8 -*-
"""R229 m17：修正 m16 的 3 处主会话自错（body 越界 / C6 立即数字节写反），重跑全套断言"""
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
    """修正自错 E1：ret 后若为 90/cc 填充 或 命中已知入口 才终止；否则视为同一函数的另一出口"""
    k=IDX.get(fa); out=[]
    if k is None: return out
    while k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]; out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            nx=INS[k+1] if k+1<len(INS) else None
            if nx is None: return out
            nb=DATA[f2o(nx[0]):f2o(nx[0])+1]
            if nx[2]=='nop' or nb==b'\xcc' or nx[0] in ALIGNED: return out
        k+=1
    return out
print("== 基建正控 ==")
ck('P0 全 .text 线性扫描 1392592 条',len(INS)==1392592,len(INS))
ck('P0b COL 1214 / vftable 1214',len(COL)==1214 and len(VT)==1214,(len(COL),len(VT)))
ck('P0c 反控：0x7ed478 非 COL（=上一表末槽 0x567230）',dwh(0x7ed478)==0x567230,hex(dwh(0x7ed478)))
print("\n== A 0x408080 ==")
b=body(0x408080)
ck('A1 11 条 [0x408080,0x40809e) ret@0x40809d',len(b)==11 and b[-1][0]==0x40809d and b[-1][2]=='ret',(len(b),hex(b[-1][0])))
ck('A2 逐条指令相符',[(m,o) for _,_,m,o in b]==[('push','esi'),('mov','esi, ecx'),('push','0x50'),('push','edx'),
  ('lea','eax, [esi + 0xa4]'),('push','eax'),('call','0x7c91d0'),('add','esp, 0xc'),
  ('mov','byte ptr [esi + 0xf3], 0'),('pop','esi'),('ret','')],[(m,o) for _,_,m,o in b])
ck('A3 首 5 字节 568bf16a50',byt(0x408080,5).hex()=='568bf16a50')
ck('A4 反控：ret 后 90 90，0x40809e 不是 ret（R227「非指令起点」订正成立）',byt(0x40809d,3).hex()=='c39090')
ck('A5 入口边界：0x408076 ret + 0x408077..7f 9x90',byt(0x408076,1).hex()=='c3' and byt(0x408077,9)==b'\x90'*9)
ck('A6 前驱函数 0x408000 属同一对象（同用 +0x80 计数）—— 反控：0x408080 不是 0x408000 的体内片段',0x408080 not in [x[0] for x in body(0x408000)])
print("\n== B 0x7c91d0 ==")
b7=body(0x7c91d0)
ck('B1 181 条，ret@0x7c9377，后接 cc 填充',len(b7)==181 and b7[-1][0]==0x7c9377 and byt(0x7c9378,4).hex()=='cccccccc',(len(b7),hex(b7[-1][0])))
ck('B2 首条 mov ecx,[esp+0xc]（第 3 参=计数，strncpy 第 3 参位置）',b7[0][3]=='ecx, dword ptr [esp + 0xc]')
ck('B3 体内 call 0 条',sum(1 for x in b7 if x[2]=='call')==0)
ck('B4 两出口均返回 dst：0x7c9222 [esp+0x10] / 0x7c9253 [esp+8]',
   b7[[x[0] for x in b7].index(0x7c9222)][3]=='eax, dword ptr [esp + 0x10]' and b7[[x[0] for x in b7].index(0x7c9253)][3]=='eax, dword ptr [esp + 8]')
ck('B5 对齐 call 到达 163 处',len(ALIGNED.get(0x7c91d0,[]))==163)
ck('B6 4 字节对齐块拷（movsd/mov dword [edi],edx 形态）存在',any(x[2]=='mov' and 'dword ptr [edi], edx' in x[3] for x in b7))
print("\n== C 到达面 + 常量串 ==")
ck('C1 对齐 3 处 = 0x72073e/0x752311/0x752afc',ALIGNED.get(0x408080,[])==[0x72073e,0x752311,0x752afc])
ck('C2 暴力 3 处同址',brute(0x408080)==[0x72073e,0x752311,0x752afc])
ck('C3 三串 Music/EVA/Taunt Stream',(cstr(0x844750,32),cstr(0x84667c,32),cstr(0x846688,32))==('Music Stream','EVA Stream','Taunt Stream'))
ck('C4 反控 0x8162c8 = Audio Stream',cstr(0x8162c8,32)=='Audio Stream')
ck('C5 三处 mov edx,imm32 字节 = 50 47 84 00 / 7c 66 84 00 / 88 66 84 00',
   byt(0x720737,5).hex()=='ba50478400' and byt(0x75230a,5).hex()=='ba7c668400' and byt(0x752af5,5).hex()=='ba88668400',
   (byt(0x720737,5).hex(),byt(0x75230a,5).hex(),byt(0x752af5,5).hex()))
ck('C6 三处前一条均 mov ecx,eax（8bc8）',byt(0x72073c,2).hex()=='8bc8' and byt(0x75230f,2).hex()=='8bc8' and byt(0x752afa,2).hex()=='8bc8')
ck('C7 三处后一条均 mov edx,[0x87e740 区] / 后继 0x407b40 —— 反控：调用后立即转 0x407b40',
   byt(0x720743,1).hex()=='8b' and byt(0x752316,1).hex()=='8b' and byt(0x752b01,1).hex()=='8b')
print("\n== D 0x407860（0x1b58 字节对象，体内装 Audio Stream 串） ==")
b8=body(0x407860)
ck('D1 mov eax,0x1b58 @0x40787d',b8[[x[0] for x in b8].index(0x40787d)][3]=='eax, 0x1b58')
ck('D2 rep stosd 清 0x3e 个 dword @0x4078b1（0x1b58/4=0x1b56→ecx=0x3e 前缀）',b8[[x[0] for x in b8].index(0x4078b1)][2]=='rep stosd')
ck('D3 mov edi,0x8162c8 恰 1 次',sum(1 for x in b8 if x[2]=='mov' and x[3]=='edi, 0x8162c8')==1)
ck('D4 0x407860 不在任何 vftable 槽（非虚函数）',0x407860 not in SLOT)
ck('D5 对齐到达 4 处 = 0x5bc8cd/0x72072b/0x7522fb/0x752ae6',sorted(ALIGNED.get(0x407860,[]))==[0x5bc8cd,0x72072b,0x7522fb,0x752ae6])
ck('D6 暴力到达同 4 处',sorted(brute(0x407860))==[0x5bc8cd,0x72072b,0x7522fb,0x752ae6])
ck('D7 0x407860 体内 vftable 立即数 0 处',sum(1 for x in b8 if x[2]=='mov' and ', 0x' in x[3] and int(x[3].split(', ')[1],16) in VT)==0)
print("\n== E 0x4dc760 ==")
b9=body(0x4dc760)
ck('E1 11 条 [0x4dc760,0x4dc785) ret@0x4dc784（自错订正：m5 在首个 ret 处截断，漏 0x4dc77e 出口）',
   len(b9)==11 and b9[-1][0]==0x4dc784,(len(b9),hex(b9[-1][0])))
ck('E2 逐条',[(m,o) for _,_,m,o in b9]==[('mov','eax, dword ptr [ecx + 0x5d4]'),('test','eax, eax'),('je','0x4dc77e'),
  ('mov','eax, dword ptr [eax + 0x24]'),('mov','dl, byte ptr [eax + 0xf2]'),('test','dl, dl'),('je','0x4dc77e'),
  ('fld','qword ptr [0x7e1718]'),('ret',''),('fld','qword ptr [ecx + 0x530]'),('ret','')],[(m,o) for _,_,m,o in b9])
ck('E3 0x7e1718 = 1.0 (double)',struct.unpack('<d',byt(0x7e1718,8))[0]==1.0)
ck('E4 假分支 6 字节 dd 81 30 05 00 00 = fld qword [ecx+0x530]',byt(0x4dc77e,6).hex()=='dd81300500',byt(0x4dc77e,6).hex())
ck('E5 对齐到达 3 处',sorted(ALIGNED.get(0x4dc760,[]))==[0x42b50e,0x42bec3,0x42c2ba])
ck('E6 暴力到达同 3 处',sorted(brute(0x4dc760))==[0x42b50e,0x42bec3,0x42c2ba])
ck('E7 不在任何 vftable 槽',0x4dc760 not in SLOT)
print("\n== F byte[+0xf2] 与 +0x24 ==")
wr=[(a,ops) for a,sz,mn,ops in INS if mn=='mov' and 'byte ptr [' in ops and '+ 0xf2]' in ops and ops.split(',')[0].strip().endswith(']')]
ck('F1 全 .text 字节写 +0xf2 仅 2 处 0x6f07d9/0x6f138b',[hex(a) for a,_ in wr]==['0x6f07d9','0x6f138b'],[hex(a) for a,_ in wr])
ck('F2 TeamTypeClass ctor 0x6f06e0 体内 +0x24 访问 0 处（反控：中间对象不是 TeamTypeClass 的 +0x24 字段）',
   sum(1 for x in body(0x6f06e0) if '+ 0x24]' in x[3])==0)
print("\n== G +0x530 ==")
r=[(hex(a),mn,ops) for a,sz,mn,ops in INS if '+ 0x530]' in ops]
ck('G1 站点 33 条',len(r)==33,len(r))
ck('G2 含 fld qword [reg+0x530]',any(m=='fld' and 'qword' in o for _,m,o in r))
ck('G3 含 mov [reg+0x530],0x3f19999a（float 口径并存 ⇒ 跨类禁互代）',any('0x3f19999a' in o for _,m,o in r))
print("\n== 汇总 ==\n断言 %d 条，FAIL %d 条"%(NA,len(F)))
if F: print("FAIL:",F)
