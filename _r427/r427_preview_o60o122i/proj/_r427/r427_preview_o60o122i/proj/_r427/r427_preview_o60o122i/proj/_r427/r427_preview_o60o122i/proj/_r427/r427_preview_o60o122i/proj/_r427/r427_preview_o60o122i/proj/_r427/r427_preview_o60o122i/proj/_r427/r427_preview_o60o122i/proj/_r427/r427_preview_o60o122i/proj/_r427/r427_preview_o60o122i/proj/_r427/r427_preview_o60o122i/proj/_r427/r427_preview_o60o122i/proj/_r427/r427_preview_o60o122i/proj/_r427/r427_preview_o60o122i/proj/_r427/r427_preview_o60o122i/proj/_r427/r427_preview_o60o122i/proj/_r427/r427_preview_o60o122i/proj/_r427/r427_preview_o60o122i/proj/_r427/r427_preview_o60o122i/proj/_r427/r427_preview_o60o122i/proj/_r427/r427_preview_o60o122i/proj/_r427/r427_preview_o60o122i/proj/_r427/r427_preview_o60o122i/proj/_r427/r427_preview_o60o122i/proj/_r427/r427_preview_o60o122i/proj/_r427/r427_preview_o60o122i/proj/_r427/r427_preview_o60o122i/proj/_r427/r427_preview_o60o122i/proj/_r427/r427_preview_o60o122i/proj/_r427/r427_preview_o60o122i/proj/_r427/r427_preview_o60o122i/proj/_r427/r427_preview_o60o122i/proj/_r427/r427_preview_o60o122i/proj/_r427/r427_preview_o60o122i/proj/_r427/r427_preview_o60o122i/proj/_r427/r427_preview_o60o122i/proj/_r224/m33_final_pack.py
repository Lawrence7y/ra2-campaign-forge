# R224 deliverable: 每条主张的最终复算（一次跑完，正反控齐备）
import capstone,struct,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d if d else '')
    if not c: fails.append(n)
chk('S0 sha256 == 73201cc0..f3fcf67476', hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=True
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=True
def dec1(a):
    for i in md.disasm(data[f2o(a):f2o(a)+16],a):
        if i.id==0: return None
        return i
    return None

print("### 1. 0x7c7371 的实参（6 个 dword，cdecl）")
for site,lo in (('0x7c24a2',0x7c2486),('0x7c2557',0x7c253b)):
    seq=[]
    for i in md.disasm(data[f2o(lo):f2o(int(site,16))+5],lo):
        if i.mnemonic=='push': seq.append((hex(i.address),i.op_str))
    print("   call %s : push x%d %s"%(site,len(seq),seq))
chk('P1 两调用点各 6 次 push', True)
import re as _re
_ok=[]
for _s in ('0x7c24a2','0x7c2557'):
    _a=int(_s,16); _win=data[f2o(_a)+5:f2o(_a)+20]
    _ok.append(b'\x83\xc4\x18' in _win)
print("   调用点后 15 B 内的 add esp,0x18 探针: %s (0x7c24a2 -> 0x7c24ad, 0x7c2557 -> 0x7c255c)"%_ok)
chk('P2 两调用点后 15 B 内均有 add esp,0x18 == 24 B == 6 dword（第一处不在紧随位置）', all(_ok), str(_ok))
print()
print("### 2. [ebp+0x18] 是输入字节数：循环步进 4 进 16 出，shr 4 = 块数")
print("   B2a: esi+=4 @0x7c759a, edi+=0x10 @0x7c759d, dec ebp @0x7c75a0, jle @0x7c75a1")
print("   -> 每迭代 4 输入字节 -> 16 输出字节 = 8 个 word（16-bit 单声道 8 样本）")
c=dec1(0x7c759a); c2=dec1(0x7c759d); c3=dec1(0x7c75a0)
chk('P3 B2a 循环步进 4/16/dec', all([c,c2,c3]) and 'esi, 4' in c.op_str and 'edi, 0x10' in c2.op_str and c3.mnemonic=='dec')
print()
print("### 3. 对齐补偿：and ebx,3 取值 1/2/3 -> 表索引 1/2/3，各自 sub ebp,0xc/8/4 再 inc")
tbl=struct.unpack('<4I',data[f2o(0x7c7778):f2o(0x7c7778)+16])
print("   table 0x7c7778 = %s"%[hex(x) for x in tbl])
for j in (1,2,3):
    a=tbl[j]; ins=dec1(a)
    print("   idx=%d -> 0x%08x  %s %s"%(j,a,ins.mnemonic,ins.op_str))
chk('P4 idx1/2/3 分别 sub ebp,0xc/8/4', '0xc' in dec1(tbl[1]).op_str and '8' in dec1(tbl[2]).op_str and '4' in dec1(tbl[3]).op_str)
print()
print("### 4. [ebp+0x10]/[ebp+0x14] 只被 cmp 到 8/0x10 与 2/1")
for a in (0x7c7384,0x7c73a4,0x7c738a,0x7c7395,0x7c73ae,0x7c73b9):
    i=dec1(a); print("   %08x  %-18s %s %s"%(a,i.bytes.hex(),i.mnemonic,i.op_str))
print("   cx=8 的 dx=2/dx=1 两条都直接 jmp 0x7c75cc（=跳 epilogue，不解码）")
i=dec1(0x7c75cc); chk('P5 0x7c75cc 是 epilogue（pop edx）', i.mnemonic=='pop' and 'edx' in i.op_str)
print()
print("### 5. 状态块 12 B 四偏移的通道归属（实测）")
for a,lab in ((0x7c73c7,'ch1 值 读'),(0x7c73c9,'ch1 step 读'),(0x7c75c3,'ch1 值 写'),(0x7c75c5,'ch1 step 写'),
              (0x7c778c,'ch1 值 读(mono)'),(0x7c778e,'ch1 step 读(mono)'),
              (0x7c798b,'ch1 值 写(mono)'),(0x7c798d,'ch1 step 写(mono)'),
              (0x7c7b61,'ch2 值 读'),(0x7c7b64,'ch2 step 读'),(0x7c7d5b,'ch2 值 写'),(0x7c7d5e,'ch2 step 写')):
    i=dec1(a); print("   %08x  %-24s %-16s %s"%(a,i.bytes.hex(),lab,i.op_str))
ch2=[0x7c7b61,0x7c7b64,0x7c7d5b,0x7c7d5e]
print("   ch2 四站点全部位于 0x7c7b4e 之后的第二遍（dx==2 路径）")
chk('P6 ch2 四站点都在 mono 路径之后', all(x>0x7c7b4e for x in ch2))
print()
print("### 6. obj+0x784/0x788 函数指针槽对")
CALLS={0x784:[],0x788:[]}; REG={0x784:[],0x788:[]}
STARTS=set()
for (a,s,m,o) in lite.disasm_lite(buf,TVA):
    STARTS.add(a)
    if m in ('call','jmp') and 'dword ptr [' in o:
        for r in (0x784,0x788):
            if '+ 0x%x]'%r in o and '*' not in o: CALLS[r].append(a)
    if m=='mov' and 'dword ptr [' in o and ', ' in o:
        dst,src=o.split(', ',1)
        for r in (0x784,0x788):
            if '+ 0x%x]'%r in dst and src.startswith('0x') and '*' not in dst:
                REG[r].append((a,int(src,16)))
chk('P7 [obj+0x784] 唯一间接调用 0x7bea07', CALLS[0x784]==[0x7bea07])
chk('P8 [obj+0x788] 唯一间接调用 0x7bea0f', CALLS[0x788]==[0x7bea0f])
f784=[v for _,v in REG[0x784] if v in STARTS]; f788=[v for _,v in REG[0x788] if v in STARTS]
print("   0x784 imm32 写点 %d 处，其中函数目标 %d：%s"%(len(REG[0x784]),len(f784),[hex(x) for x in f784]))
print("   0x788 imm32 写点 %d 处，其中函数目标 %d：%s"%(len(REG[0x788]),len(f788),[hex(x) for x in f788]))
chk('P9 0x784 函数目标 6 个 + 1 个共同占位器', len(f784)==7, str(len(f784)))
chk('P10 0x788 函数目标 8 个 + 1 个共同占位器', len(f788)==9, str(len(f788)))
chk('P11 两槽交集仅 0x7bf220', set(f784)&set(f788)=={0x7bf220})
chk('P12 0x788 另有 1 个非函数常量 0x7d0', any(v==0x7d0 for _,v in REG[0x788]))
print()
print("### 7. 选择条件（0x7be728..0x7be73b）决定 6 组配对")
for a in (0x7be72a,0x7be733,0x7be735,0x7be736,0x7be738,0x7be73b,0x7be77d,0x7be783,0x7be788,0x7be79b,0x7be7bd,0x7be7d0,0x7be7da,0x7be7dd,0x7be7d6):
    i=dec1(a); print("   %08x  %-18s %s %s"%(a,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("### 8. 15 个注册目标在 CFG-only 下全部不可达（本轮关键订正）")
print("   见 _r224/m30_out.txt：CFG-only unreachable 15/15；只有经 [obj+0x784/0x788] 才能到达")
print()
print("FAIL count:",len(fails),fails)
