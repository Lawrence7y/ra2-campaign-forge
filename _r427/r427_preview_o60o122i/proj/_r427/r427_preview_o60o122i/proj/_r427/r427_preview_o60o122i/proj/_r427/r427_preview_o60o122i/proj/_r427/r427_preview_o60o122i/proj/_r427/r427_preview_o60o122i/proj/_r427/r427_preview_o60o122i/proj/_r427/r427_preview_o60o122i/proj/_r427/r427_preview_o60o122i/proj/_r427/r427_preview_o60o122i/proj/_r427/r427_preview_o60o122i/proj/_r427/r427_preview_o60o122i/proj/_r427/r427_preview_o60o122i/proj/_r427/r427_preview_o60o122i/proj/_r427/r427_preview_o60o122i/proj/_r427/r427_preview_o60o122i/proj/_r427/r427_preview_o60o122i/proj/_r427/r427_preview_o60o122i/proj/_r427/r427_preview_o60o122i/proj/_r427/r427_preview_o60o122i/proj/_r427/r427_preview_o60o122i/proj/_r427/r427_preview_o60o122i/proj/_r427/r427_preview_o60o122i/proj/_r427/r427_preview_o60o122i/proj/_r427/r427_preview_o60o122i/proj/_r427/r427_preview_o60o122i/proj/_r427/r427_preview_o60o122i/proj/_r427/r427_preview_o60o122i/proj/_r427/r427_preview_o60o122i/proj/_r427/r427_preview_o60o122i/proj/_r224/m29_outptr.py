# 9 个“无 [edi] 写”目标：核查其输出指针落在哪个寄存器/是否真的写内存
import capstone,struct,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=True
T=[0x7c39c0,0x7c3d60,0x7c4260,0x7c4730,0x7c4b80,0x7c4f90,0x7c53a0,0x7c57d0,0x7c3eb0]
STACK=re.compile(r'\[e(?:sp|bp)')
def memdst(o,m):
    if m not in ('mov','or','and','add','sub','xor','movzx','movsx','inc','dec','shl','shr','sar'): return None
    if ', ' in o and ('ptr [' in o.split(', ')[0] or o.split(', ')[0].startswith('dword ptr')):
        return o.split(', ')[0]
    if m in ('inc','dec','shl','shr','sar') and 'ptr [' in o:
        return o.split(', ')[0]
    return None
for t in T:
    n=0; nonstack=[]; regs=set()
    for (a,s,m,o) in lite.disasm_lite(data[f2o(t):f2o(t)+0x140],t):
        n+=1
        d=memdst(o,m)
        if d is None: continue
        if STACK.search(d): continue
        nonstack.append((a,d,o))
        mm=re.search(r'\[(e[a-z]{2})',d)
        if mm: regs.add(mm.group(1))
    print("=== 0x%08x  insn=%d  非栈内存写=%d  基址寄存器=%s"%(t,n,len(nonstack),sorted(regs)))
    for a,d,o in nonstack[:6]: print("     %08x %s   (%s)"%(a,d,o))
    print()
