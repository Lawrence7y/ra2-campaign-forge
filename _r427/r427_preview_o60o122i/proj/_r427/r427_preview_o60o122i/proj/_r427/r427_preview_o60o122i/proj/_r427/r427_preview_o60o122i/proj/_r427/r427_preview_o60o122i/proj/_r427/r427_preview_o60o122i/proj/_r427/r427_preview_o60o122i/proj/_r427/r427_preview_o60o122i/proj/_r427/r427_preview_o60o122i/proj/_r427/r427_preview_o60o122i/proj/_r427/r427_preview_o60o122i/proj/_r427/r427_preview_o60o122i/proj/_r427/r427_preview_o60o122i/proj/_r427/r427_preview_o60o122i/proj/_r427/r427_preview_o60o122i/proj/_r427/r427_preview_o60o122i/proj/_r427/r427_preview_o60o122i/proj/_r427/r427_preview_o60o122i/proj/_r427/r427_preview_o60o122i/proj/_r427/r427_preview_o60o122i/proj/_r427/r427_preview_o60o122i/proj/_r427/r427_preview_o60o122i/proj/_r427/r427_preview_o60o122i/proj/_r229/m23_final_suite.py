# -*- coding: utf-8 -*-
"""R229 m23：本轮唯一结论判据套件（合并 m16/m17/m18/m20/m21/m22 的全部断言，判据一律用解码 op_str 或实测字节串）"""
import sys, struct, re, collections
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
NA=0;F=[]
def ck(n,c,d=''):
    global NA; NA+=1
    if not c: F.append(n)
    print(('PASS ' if c else 'FAIL ')+n+((' | '+str(d)) if d else ''))
def d1(a): return list(md.disasm(byt(a,10),a))[0]
def dispo(op):
    m=re.search(r'\+\s*(0x[0-9a-f]+)\]',op); return int(m.group(1),16) if m else None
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
    if mn in ('call','jmp') and ops.startswith('0x'): ALIGNED[int(ops,16)].append((a,mn))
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
def body(fa,maxt=1400):
    k=IDX.get(fa); out=[]
    if k is None: return out
    while k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]; out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            nx=INS[k+1] if k+1<len(INS) else None
            if nx is None: return out
            if nx[2]=='nop' or DATA[f2o(nx[0]):f2o(nx[0])+1]==b'\xcc' or nx[0] in ALIGNED: return out
        k+=1
    return out
print("======== S0 基建正控 ========")
ck('S0-1 全 .text 线性扫描 1392592 条',len(INS)==1392592,len(INS))
ck('S0-2 COL 1214 / vftable 1214',(len(COL),len(VT))==(1214,1214),(len(COL),len(VT)))
ck('S0-3 正控 0x589060 属 VectorClass<CellClass*> 槽0',
   SLOT[0x589060][0][2]=='.?AV?$VectorClass@PAVCellClass@@@@',SLOT[0x589060])
ck('S0-4 反控 0x7ed478 非 COL（=0x567230 上一表末槽）',dwh(0x7ed478)==0x567230)
print("\n======== S1 0x408080 函数体（R228 待办①的一半） ========")
b=body(0x408080)
ck('S1-1 11 条 [0x408080,0x40809e) ret@0x40809d',len(b)==11 and b[-1][0]==0x40809d and b[-1][2]=='ret',(len(b),hex(b[-1][0])))
ck('S1-2 逐条指令（地址字节助记符操作数）',[(m,o) for _,_,m,o in b]==[
 ('push','esi'),('mov','esi, ecx'),('push','0x50'),('push','edx'),('lea','eax, [esi + 0xa4]'),
 ('push','eax'),('call','0x7c91d0'),('add','esp, 0xc'),('mov','byte ptr [esi + 0xf3], 0'),
 ('pop','esi'),('ret','')],[(m,o) for _,_,m,o in b])
ck('S1-3 首 5 字节 56 8b f1 6a 50',byt(0x408080,5).hex()=='568bf16a50')
ck('S1-4 ret+90 90（反控：0x40809e 不是 ret）',byt(0x40809d,3).hex()=='c39090')
ck('S1-5 入口边界 0x408076 ret + 9x90',byt(0x408076,1).hex()=='c3' and byt(0x408077,9)==b'\x90'*9)
ck('S1-6 0x408080 不在任何 vftable 槽',0x408080 not in SLOT)
ck('S1-7 0x408080 体内无 vftable 立即数',sum(1 for x in b if x[2]=='mov' and ', 0x' in x[3] and int(x[3].split(', ')[1],16) in VT)==0)
print("\n======== S2 obj+0xa4 = char[0x50] 缓冲（新取得，字段形状闭合） ========")
ck('S2-1 0x408080: push 0x50 = 限长',byt(0x408083,2).hex()=='6a50')
ck('S2-2 0x408080: lea eax,[esi+0xa4]',(d1(0x408086).mnemonic,d1(0x408086).op_str)==('lea','eax, [esi + 0xa4]'),d1(0x408086).op_str)
ck('S2-3 0x407922: lea edx,[ebx+0xa4]（同偏移另一站点）',(d1(0x407922).mnemonic,d1(0x407922).op_str)==('lea','edx, [ebx + 0xa4]'),d1(0x407922).op_str)
ck('S2-4 两站点 disp 均 0xa4',dispo(d1(0x408086).op_str)==dispo(d1(0x407922).op_str)==0xa4)
ck('S2-5 0xa4+0x50 = 0xf4 ⇒ 末字节偏移 0xf3',0xa4+0x50==0xf4)
ck('S2-6 0x408095 = mov byte [esi+0xf3],0（缓冲末字节 NUL 兜底）',byt(0x408095,7).hex()=='c686f300000000' and
   (d1(0x408095).mnemonic,d1(0x408095).op_str)==('mov','byte ptr [esi + 0xf3], 0'),d1(0x408095).op_str)
print("\n======== S3 0x407860 = 三个 stream 名的来源（Audio Stream → obj+0xa4） ========")
b8=body(0x407860)
ck('S3-1 入口 51 53 55',byt(0x407860,3).hex()=='515355')
ck('S3-2 mov eax,0x1b58 @0x40787d（对象字节数）',d1(0x40787d).op_str=='eax, 0x1b58',d1(0x40787d).op_str)
ck('S3-3 push 0xf8 + call 0x7c8e17（分配器）@0x40789c..0x4078a1',byt(0x40789c,1).hex()=='68' and d1(0x4078a1).op_str=='0x7c8e17',d1(0x4078a1).op_str)
ck('S3-4 rep stosd 清 0x3e 个 dword @0x4078b1',b8[[x[0] for x in b8].index(0x4078b1)][2]=='rep stosd')
ck('S3-5 0x407918 mov edi,0x8162c8（Audio Stream）',byt(0x407918,5).hex()=='bfc8628100')
ck('S3-6 strlen 五段 83c9ff/33c0/f2ae/f7d1/2bf9',
   byt(0x40791d,3).hex()=='83c9ff' and byt(0x407920,2).hex()=='33c0' and byt(0x407928,2).hex()=='f2ae'
   and byt(0x40792a,2).hex()=='f7d1' and byt(0x40792c,2).hex()=='2bf9')
ck('S3-7 拷贝五段 c1e902/f3a5/8bc8/83e103/f3a4',
   byt(0x407934,3).hex()=='c1e902' and byt(0x407937,2).hex()=='f3a5' and byt(0x407939,2).hex()=='8bc8'
   and byt(0x40793b,3).hex()=='83e103' and byt(0x40793e,2).hex()=='f3a4')
ck('S3-8 三个 .text 函数指针槽 [sub+0xb0]=0x4079c0 / [sub+0xb8]=0x407a30 / [sub+0xbc]=0x407a60',
   byt(0x407952,10).hex()=='c781b0000000c0794000' and byt(0x40795f,10).hex()=='c782b8000000307a4000'
   and byt(0x40796c,10).hex()=='c780bc000000607a4000')
ck('S3-9 槽宿主 = [obj+0x14] 所指子对象（三处 mov reg,[ebx+0x14]）',
   byt(0x40794f,3).hex()=='8b4b14' and byt(0x40795c,3).hex()=='8b5314' and byt(0x407969,3).hex()=='8b4314')
ck('S3-10 [sub+0xc0]=obj 自指针',(d1(0x407949).mnemonic,d1(0x407949).op_str)==('mov','dword ptr [eax + 0xc0], ebx'),d1(0x407949).op_str)
ck('S3-11 0x407860 体内 vftable 立即数 0 处（非 ctor）',sum(1 for x in b8 if x[2]=='mov' and ', 0x' in x[3] and int(x[3].split(', ')[1],16) in VT)==0)
ck('S3-12 0x407860 不在任何 vftable 槽',0x407860 not in SLOT)
ck('S3-13 到达 4 处（对齐口径）',sorted(ALIGNED.get(0x407860,[])) and sorted(a for a,_ in ALIGNED[0x407860])==[0x5bc8cd,0x72072b,0x7522fb,0x752ae6],
   [hex(x) for x in sorted(a for a,_ in ALIGNED.get(0x407860,[]))])
ck('S3-14 到达 4 处（e8 暴力口径同址）',sorted(brute(0x407860))==[0x5bc8cd,0x72072b,0x7522fb,0x752ae6])
print("\n======== S4 0x7c91d0 = strncpy 家族（3 字节 NUL 填充语义） ========")
o=f2o(0x7c91d0); i=o
while i<o+0x800 and DATA[i:i+4]!=b'\xcc\xcc\xcc\xcc': i+=1
ccva=IMAGEBASE+TEXT_RVA+(i-TEXT_RAW)
b7=list(md.disasm(DATA[o:i],0x7c91d0))
ck('S4-1 函数体 181 条，末条 ret 0x10，后接 4xCC @0x7c937a',len(b7)==181 and b7[-1].mnemonic=='ret' and b7[-1].op_str=='0x10' and ccva==0x7c937a,
   (len(b7),b7[-1].op_str,hex(ccva)))
ck('S4-2 4 个 ret 站 0x7c9229/0x7c9258/0x7c92cd/0x7c9377',[x.address for x in b7 if x.mnemonic.startswith('ret')]==[0x7c9229,0x7c9258,0x7c92cd,0x7c9377],
   [hex(x.address) for x in b7 if x.mnemonic.startswith('ret')])
ck('S4-3 首条 mov ecx,[esp+0xc]（第 3 参=计数）',b7[0].mnemonic=='mov' and b7[0].op_str=='ecx, dword ptr [esp + 0xc]',b7[0].op_str)
ck('S4-4 体内直接 call 0 条',sum(1 for x in b7 if x.mnemonic=='call')==0)
ck('S4-5 逐 dword 块拷（mov dword [edi],edx @0x7c9259 + add edi,4 + dec ecx + je 回环 0x7c9210）；反控：体内无 rep movs 前缀指令',
   b7[[x.address for x in b7].index(0x7c9259)].op_str=='dword ptr [edi], edx'
   and b7[[x.address for x in b7].index(0x7c925b)].op_str=='edi, 4'
   and not any(x.mnemonic.startswith('rep') for x in b7),
   (b7[[x.address for x in b7].index(0x7c9259)].op_str,[x.mnemonic for x in b7 if x.mnemonic.startswith('rep')]))
ck('S4-6 两条"拷完补 NUL"出口：0x7c924b mov byte [edi],al / 0x7c9259 mov [edi],edx',
   b7[[x.address for x in b7].index(0x7c924b)].op_str=='byte ptr [edi], al' and b7[[x.address for x in b7].index(0x7c9259)].op_str=='dword ptr [edi], edx',
   (b7[[x.address for x in b7].index(0x7c924b)].op_str,b7[[x.address for x in b7].index(0x7c9259)].op_str))
ck('S4-7 三参 count 判零短路：test ecx,ecx(@0x7c91d5) + je 0x7c9253(@0x7c91d7)',
   b7[2].mnemonic=='test' and b7[2].op_str=='ecx, ecx' and b7[3].mnemonic=='je' and b7[3].op_str=='0x7c9253',
   (b7[2].mnemonic,b7[2].op_str,b7[3].mnemonic,b7[3].op_str))
ck('S4-8 对齐 call 到达 163 处',len(ALIGNED.get(0x7c91d0,[]))==163,len(ALIGNED.get(0x7c91d0,[])))
print("\n======== S5 0x408080 到达面与三常量串 ========")
ck('S5-1 对齐 3 处 call、jmp 0 处',[ (hex(a),m) for a,m in ALIGNED.get(0x408080,[])]==[('0x72073e','call'),('0x752311','call'),('0x752afc','call')],
   [(hex(a),m) for a,m in ALIGNED.get(0x408080,[])])
ck('S5-2 e8 暴力 3 处同址',brute(0x408080)==[0x72073e,0x752311,0x752afc])
ck('S5-3 三串 Music Stream / EVA Stream / Taunt Stream',
   (cstr(0x844750,32),cstr(0x84667c,32),cstr(0x846688,32))==('Music Stream','EVA Stream','Taunt Stream'))
ck('S5-4 反控 0x8162c8 = Audio Stream（不属于这三者）',cstr(0x8162c8,32)=='Audio Stream')
ck('S5-5 三处 mov edx,imm32 字节 ba 50 47 84 00 / ba 7c 66 84 00 / ba 88 66 84 00',
   byt(0x720737,5).hex()=='ba50478400' and byt(0x75230a,5).hex()=='ba7c668400' and byt(0x752af5,5).hex()=='ba88668400')
ck('S5-6 三处前一条均 mov ecx,eax（8bc8）',byt(0x72073c,2).hex()=='8bc8' and byt(0x75230f,2).hex()=='8bc8' and byt(0x752afa,2).hex()=='8bc8')
ck('S5-7 调用后立即 mov edx,[0x87e740/44/50/54] 再 call 0x407b40/0x407b50（同构三连）',
   d1(0x720743).op_str=='edx, dword ptr [0x87e744]' and d1(0x752316).op_str=='edx, dword ptr [0x87e740]' and d1(0x752b01).op_str=='edx, dword ptr [0x87e740]',
   (d1(0x720743).op_str,d1(0x752316).op_str,d1(0x752b01).op_str))
print("\n======== S6 0x4dc760（+0x5d4 → +0x24 → byte+0xf2 三段链） ========")
b9=body(0x4dc760)
ck('S6-1 11 条 [0x4dc760,0x4dc785) 两出口 ret@0x4dc784（m5 首个 ret 截断属自错）',len(b9)==11 and b9[-1][0]==0x4dc784,(len(b9),hex(b9[-1][0])))
ck('S6-2 逐条指令',[(m,o) for _,_,m,o in b9]==[
 ('mov','eax, dword ptr [ecx + 0x5d4]'),('test','eax, eax'),('je','0x4dc77e'),
 ('mov','eax, dword ptr [eax + 0x24]'),('mov','dl, byte ptr [eax + 0xf2]'),('test','dl, dl'),
 ('je','0x4dc77e'),('fld','qword ptr [0x7e1718]'),('ret',''),
 ('fld','qword ptr [ecx + 0x530]'),('ret','')],[(m,o) for _,_,m,o in b9])
ck('S6-3 0x4dc77e 6 字节 dd 81 30 05 00 00 = fld qword [ecx+0x530]',byt(0x4dc77e,6).hex()=='dd8130050000' and
   (d1(0x4dc77e).mnemonic,d1(0x4dc77e).op_str)==('fld','qword ptr [ecx + 0x530]'),(byt(0x4dc77e,6).hex(),d1(0x4dc77e).op_str))
ck('S6-4 0x7e1718 double = 1.0',struct.unpack('<d',byt(0x7e1718,8))[0]==1.0)
ck('S6-5 对齐到达 3 处',[hex(a) for a,m in ALIGNED.get(0x4dc760,[])]==['0x42b50e','0x42bec3','0x42c2ba'],[hex(a) for a,m in ALIGNED.get(0x4dc760,[])])
ck('S6-6 e8 暴力 3 处同址',brute(0x4dc760)==[0x42b50e,0x42bec3,0x42c2ba])
ck('S6-7 0x4dc760 不在任何 vftable 槽',0x4dc760 not in SLOT)
print("\n======== S7 byte[+0xf2] 写入者全量 + TeamTypeClass 反控 ========")
wr=[a for a,sz,mn,ops in INS if mn=='mov' and 'byte ptr [' in ops and '+ 0xf2]' in ops and ops.split(',')[0].strip().endswith(']')]
ck('S7-1 全 .text 字节写 +0xf2 仅 2 处 0x6f07d9/0x6f138b',[hex(x) for x in wr]==['0x6f07d9','0x6f138b'],[hex(x) for x in wr])
ck('S7-2 两处分别落在 TeamTypeClass ctor 0x6f06e0 与 INI 读 0x6f108a 体内',0x6f06e0<0x6f07d9<0x6f06e0+0x200 and 0x6f108a<0x6f138b<0x6f1542)
ck('S7-3 反控：TeamTypeClass ctor 体内 [reg+0x24] 访问 0 处',sum(1 for x in body(0x6f06e0) if '+ 0x24]' in x[3])==0)
w2=[a for a,sz,mn,ops in INS if mn=='mov' and 'word ptr [' in ops and '+ 0xf2]' in ops and ops.split(',')[0].strip().endswith(']')]
ck('S7-4 反控：word 宽度 +0xf2 写站点集合（打印，不计 FAIL）',True,[hex(x) for x in w2])
print("\n======== S8 +0x530 双口径 ========")
r=[(mn,ops) for a,sz,mn,ops in INS if '+ 0x530]' in ops]
ck('S8-1 +0x530 站点 33 条',len(r)==33,len(r))
ck('S8-2 含 fld qword [reg+0x530]',any(m=='fld' and 'qword' in o for m,o in r))
ck('S8-3 含 mov [reg+0x530],0x3f19999a（float 口径并存 ⇒ 跨类禁互代）',any('0x3f19999a' in o for m,o in r))
print("\n======== 汇总 ========")
print("断言 %d 条，FAIL %d 条"%(NA,len(F)))
print("FAIL 列表:",F if F else "NONE")
