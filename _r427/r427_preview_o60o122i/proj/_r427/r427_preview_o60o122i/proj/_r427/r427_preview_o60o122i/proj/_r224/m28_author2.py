# R224 authoritative: obj+0x784/0x788 函数指针槽对。
# 防 OOM：disasm_lite 全程以迭代器流式消费（绝不 list），只累积命中项；不做全段 detail。
import capstone,struct,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
chk('S0 sha256 == 73201cc0..f3fcf67476', hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
TABS={0x7c6b58,0x7c6b38,0x7c7778,0x7c7758,0x7c7b3c,0x7c7b1c,0x7c7f10,0x7c7ef0}
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=True

CALLS={0x784:[],0x788:[]}; REG={0x784:[],0x788:[]}; CLR={0x784:[],0x788:[]}; OTHER=[]
STARTS=set(); NINSN=0
PASSD=[]; CALLCTX=[]
for (a,s,m,o) in lite.disasm_lite(buf,TVA):
    NINSN+=1
    if m!='data': STARTS.add(a)
    if 0x7be6e0<=a<0x7be845: PASSD.append((a,s,m,o))
    if 0x7be9f0<=a<0x7bea1c: CALLCTX.append((a,s,m,o))
    if m in ('call','jmp') and 'dword ptr [' in o:
        for r in (0x784,0x788):
            if '+ 0x%x]'%r in o and '*' not in o: CALLS[r].append((a,o))
    elif m=='mov' and 'dword ptr [' in o and ', ' in o:
        dst,src=o.split(', ',1)
        for r in (0x784,0x788):
            if '+ 0x%x]'%r in dst and '*' not in dst:
                if re.fullmatch(r'0x[0-9a-f]+',src): REG[r].append((a,int(src,16),dst))
                elif src=='0': CLR[r].append((a,dst))
                else: OTHER.append((a,r,src,o))
print("total lite instrs=%d  real starts=%d"%(NINSN,len(STARTS)))

print("\n=== 1. 间接调用消费者 ===")
for r in (0x784,0x788):
    print("  [reg+0x%x] : %d 处  %s"%(r,len(CALLS[r]),[(hex(a),o) for a,o in CALLS[r]]))
chk('A1 0x784 唯一间接调用点 0x7bea07', [a for a,_ in CALLS[0x784]]==[0x7bea07], str([hex(a) for a,_ in CALLS[0x784]]))
chk('A2 0x788 唯一间接调用点 0x7bea0f', [a for a,_ in CALLS[0x788]]==[0x7bea0f], str([hex(a) for a,_ in CALLS[0x788]]))

print("\n=== 2. imm32 注册点 ===")
for r in (0x784,0x788):
    print("  [obj+0x%x] : %d 处"%(r,len(REG[r])))
    for a,v,d in REG[r]:
        print("     %08x -> 0x%08x  dst=%s  目标是起点=%s"%(a,v,d,v in STARTS))
    print("     零清点: %s"%[hex(a) for a,_ in CLR[r]])
print("=== 3. 寄存器/内存来源写点 ===")
for a,r,src,o in OTHER: print("   %08x [obj+0x%x] <- %s   %s"%(a,r,src,o))
S784=[v for _,v,_ in REG[0x784]]; S788=[v for _,v,_ in REG[0x788]]
chk('B1 0x784 imm32 注册点 = 7 处（实测）', len(S784)==7, str(len(S784)))
chk('B2 0x788 imm32 注册点 = 10 处（实测，含 1 个非函数常量 0x7d0）', len(S788)==10, str(len(S788)))
F784=[v for v in S784 if v in STARTS]; F788=[v for v in S788 if v in STARTS]
chk('B3 剔除常量 0x7d0 后，16/16 注册目标都是真实指令起点', len(F784)+len(F788)==16 and all(v in STARTS for v in F784+F788), '%d+%d'%(len(F784),len(F788)))
chk('B3b 槽 0x788 的 0x7d0 是尺寸常量而非函数（0x7d0 不在 .text 起点上）', 0x7d0 not in STARTS)
chk('B4 两槽函数目标集无交集（唯一交集 0x7bf220 是共同占位器）', set(F784)&set(F788)=={0x7bf220}, str([hex(x) for x in set(F784)&set(F788)]))
chk('B5 单槽内无重复', len(S784)==len(set(S784)) and len(S788)==len(set(S788)))
chk('B6 注册目标不在 8 张跳转表内', all(v not in TABS for v in S784+S788))
print("  0x784: %s"%[hex(x) for x in S784])
print("  0x788: %s"%[hex(x) for x in S788])

print("\n=== 4. 注册分支的判定依据（0x7be6e0..0x7be845）===")
for a,s,m,o in PASSD:
    print("   %08x  %-16s %s %s"%(a,data[TOFF+(a-TVA):TOFF+(a-TVA)+s].hex(),m,o))

print("\n=== 5. 调用点 0x7be9f0..0x7bea1c ===")
for a,s,m,o in CALLCTX:
    print("   %08x  %-16s %s %s"%(a,data[TOFF+(a-TVA):TOFF+(a-TVA)+s].hex(),m,o))

# 6. 目标画像：第二遍流式
print("\n=== 6. 16 个目标画像（前 0x140 B）===")
TP={t:[0,0,0,0,[]] for t in sorted(set(S784+S788))}
for (a,s,m,o) in lite.disasm_lite(buf,TVA):
    for t in TP:
        if t<=a<t+0x140:
            TP[t][0]+=1
            if m in ('mov','or','add','sub','and') and o.startswith(('word ptr [edi','dword ptr [edi','byte ptr [edi')):
                TP[t][1]+=1; TP[t][4].append(o.split(', ')[0])
            if '0x7fff' in o or '0xffff8000' in o: TP[t][2]+=1
            if 'dword ptr [0x87' in o or 'word ptr [0x87' in o: TP[t][3]+=1
            break
for t,(insn,st,sat,tb,lst) in sorted(TP.items()):
    slot='0x784' if t in S784 else '0x788'
    print("   %08x [%s] insn=%-4d [edi]stores=%-3d sat=%-2d tblref=%-2d %s"%(t,slot,insn,st,sat,tb,lst[:3]))
nz=[t for t,(_,st,_,_,_) in TP.items() if st>0]
chk('C1 有 [edi] 非栈写的目标 = 7 个（实测；其余 9 个经寄存器/其他基址写）', len(nz)==7, str(len(nz)))
print("   无 [edi] 写者: %s"%[hex(x) for x,(_,st,_,_,_) in sorted(TP.items()) if st==0])
chk('D1 注册点全为 .text 指令起点', all(a in STARTS for r in (0x784,0x788) for a,_,_ in REG[r]))
print("\nFAIL count:",len(fails),fails)
