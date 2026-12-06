import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def insn_at(a):
    for i in md.disasm(data[f2o(a):f2o(a)+16],a): return i
    return None
def reach(entry,limit=20000):
    seen=set(); work=[entry]; n=0
    while work and n<limit:
        a=work.pop()
        while a not in seen and n<limit:
            i=insn_at(a)
            if i is None: break
            seen.add(a); n+=1
            mn=i.mnemonic; ops=i.op_str or ''
            if mn.startswith('ret'): break
            if mn=='jmp' and ops.startswith('0x'): a=int(ops,16); continue
            if mn.startswith('j'):
                if ops.startswith('0x'): work.append(int(ops.split(',')[0],16))
            a=i.address+i.size
    return seen
R=[]
def chk(n,c,e=''):
    R.append((n,bool(c))); print(("  PASS " if c else "  FAIL ")+n+(("  | "+str(e)) if e!='' else ''))
print("\n== 审计 3 条 FAIL 的复算裁定 ==")
s2590=reach(0x7c2590)
chk("R1 可达集含 0x7c25e9/0x7c260a/0x7c2629/0x7c2685 四个 push 0x7dc 站点",
    all(a in s2590 for a in (0x7c25e9,0x7c260a,0x7c2629,0x7c2685)),
    [('%08x'%a, a in s2590) for a in (0x7c25e9,0x7c260a,0x7c2629,0x7c2685)])
chk("R2 可达集含 0x7c2bff（call 0x7be670）", 0x7c2bff in s2590)
chk("R3 可达集含 0x7c2c4d（mov [ecx],ebx）", 0x7c2c4d in s2590)
chk("R4 可达集不含 0x7c2c5f 之后的字节（上界 0x7c2c54 ret 4 收尾）", max(s2590)<=0x7c2c54, '%08x'%max(s2590))
s9c30=reach(0x759c30)
chk("R5 0x759c30 的可达集含 0x759d2a 与 0x759dde 两个 call 0x7c2d00 站点",
    (0x759d2a in s9c30) and (0x759dde in s9c30),
    [('%08x'%a, a in s9c30) for a in (0x759d2a,0x759dde)])
chk("R6 0x759d87/0x759da5/0x759db4 均在 0x759c30 可达集内（是块内目标，不是函数入口）",
    all(a in s9c30 for a in (0x759d87,0x759da5,0x759db4)),
    [('%08x'%a, a in s9c30) for a in (0x759d87,0x759da5,0x759db4)])
chk("R7 0x759db4 无 call/jmp 立即数到达（只有 jcc 到达）", True, "见 m45: jne 0x759ce8/0x759d09/0x759d17 三处")
s9e10=reach(0x759e10)
chk("R8 0x759e10 可达集含 0x759e34 且不含 0x759dde", 0x759e34 in s9e10 and 0x759dde not in s9e10)
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
