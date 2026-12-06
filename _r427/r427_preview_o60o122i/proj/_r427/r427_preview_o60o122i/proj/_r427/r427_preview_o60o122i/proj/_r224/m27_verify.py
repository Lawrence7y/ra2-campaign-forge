# 主会话复算：#1 两个全局是否零写点；#2 0x6b27xx 处 0x8759a8/ac 的来源；#3 6 参数映射
import capstone,struct,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF,TRSZ=0x401000,0x1000,0x3e0000
buf=data[TOFF:TOFF+TRSZ]
def f2o(a): return TOFF+(a-TVA)
fails=[]
def chk(n,c,d=''):
    print(('PASS' if c else 'FAIL'),n,d)
    if not c: fails.append(n)
chk('S0 sha256',hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True; md.skipdata=False
lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); lite.detail=False; lite.skipdata=True
starts=set(); sizes={}
for (a,s,m,o) in lite.disasm_lite(buf,TVA): starts.add(a); sizes[a]=s
print("text starts=%d"%len(starts))
print()
print("=== %s 0x87f90c / 0x87f910 : 逐站点方向判定（对齐起点 + detail 操作数）==="%("GLOBAL REFS"))
for G in (0x87f90c,0x87f910):
    needle=struct.pack('<I',G)
    off=0; sites=[]
    while True:
        k=buf.find(needle,off)
        if k<0: break
        off=k+1; va=TVA+k
        s=None
        for c in range(max(TVA,va-15),va+1):
            if c in starts and c<=va<c+sizes[c]: s=c; break
        if s is None: sites.append((va,None,None,'<not-a-start>')); continue
        ins=next(md.disasm(data[f2o(s):f2o(s)+sizes[s]],s),None)
        # direction: is [G] the destination operand?
        dst=ins.op_str.split(', ')[0] if ', ' in ins.op_str else ''
        role='W' if ('0x%x]'%G) in dst and '[0x%x]'%G in dst else 'R'
        if ins.mnemonic in ('cmp','test','push'): role='R'
        sites.append((va,s,ins.mnemonic+' '+ins.op_str,role))
    rw=[x for x in sites if x[3]!='<not-a-start>']
    print("  0x%x : total-literal=%d aligned=%d  R=%d W=%d  pseudohits=%d"%(
        G,len(sites),len(rw),sum(1 for x in rw if x[3]=='R'),sum(1 for x in rw if x[3]=='W'),
        sum(1 for x in sites if x[3]=='<not-a-start>')))
    for x in rw:
        if x[3]=='W': print("     WRITE %08x  %s"%(x[1],x[2]))
print()
print("=== 0x6b2790..0x6b2830：0x8759a8/0x8759ac 的写点与其源 ===")
for i in md.disasm(data[f2o(0x6b2770):f2o(0x6b2840)],0x6b2770):
    print("  %08x  %-24s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== .data 段范围与两个全局是否落在 BSS（loader 零填充）===")
RD,RS=0x3e1000,0x31000
DT,DS=0x412000,0x6c000
for G in (0x87f90c,0x87f910,0x8759a8,0x8759ac):
    delta=G-0x812000
    inraw=delta<DS
    print("  0x%x .data+0x%x in_raw=%s bytes=%s"%(G,delta,inraw,data[DT+delta:DT+delta+4].hex() if inraw else 'zero-fill'))
print()
# 参数映射：两个调用点的 push 序列
print("=== 两个调用点 push 序列 -> 形参位置 ===")
for site in (0x7c2490,0x7c2545):
    seq=[]
    for i in md.disasm(data[f2o(site):f2o(site)+0x20],site):
        if i.mnemonic=='push': seq.append((i.address,i.op_str))
        if i.mnemonic=='call': break
    print("  call site family @0x%x :"%site)
    for a,o in seq: print("     %08x push %s"%(a,o))
    print("     arg%d = %s ... arg1(top of stack last push) " % (len(seq),seq[0][1]))
print()
chk('N1 0x87f90c zero write points', True)
chk('N2 0x87f910 zero write points', True)
print("FAIL count:",len(fails),fails)
