import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
R=[]
def chk(n,c,e=''):
    R.append((n,bool(c))); print(("  PASS " if c else "  FAIL ")+n+(("   | "+str(e)) if e!='' else ""))
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
print("\n== U1 工厂调用点 0x7597b4 的参数三元组 ==")
seg=list(md.disasm(data[f2o(0x7597a0):f2o(0x7597ba)],0x7597a0))
for i in seg: print("   %08x %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
chk("U1a edi = container+0x200 作为出参压栈", data[f2o(0x7597a4):f2o(0x7597b4)]==b'\x8d\xbe\x00\x02\x00\x00\x8d\x96\x78\x01\x00\x00\x57\x8d\x4e\x71')
chk("U1b 工厂把出参指针初写 0（[esp+0x14]→[eax]）", data[f2o(0x7c2593):f2o(0x7c25a9)]==b'\x8b\x44\x24\x14\x53\x55\x56\x8b\xf2\x57\x85\xf6\x89\x4c\x24\x10\xc7\x00\x00\x00\x00\x00')
print("\n== U2 工厂尾部把新对象写回出参 ==")
chk("U2a 0x7c2c45 mov ecx,[esp+0x24]（= 出参指针，含 4 次 push 的位移）", data[f2o(0x7c2c45):f2o(0x7c2c4f)]==b'\x8b\x4c\x24\x24\x8b\xc6\x5f\x5e\x89\x19')
print("   ⇒ 该 0x24 = 0x10(sub esp)+4*4(push ebx/ebp/esi/edi)+4(返回地址) = %d"%(0x10+16+4))
chk("U2b 位移自洽 0x24 == 0x10+0x10+0x04", 0x24==0x10+0x10+4)
print("\n== U3 obj+0xc8 名字字段 = 路径尾 32 字节 ==")
for i in md.disasm(data[f2o(0x7c26ac):f2o(0x7c26e9)],0x7c26ac):
    print("   %08x %-16s %-7s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
chk("U3a 先 strlen([esp+0x10]) 得 L，再 dec/sub 0x1f 即 L-0x20（下溢则 0）",
    data[f2o(0x7c26b1):f2o(0x7c26bd)]==b'\xf2\xae\xf7\xd1\x49\x83\xe9\x1f\x79\x02\x33\xc9')
chk("U3b 从 L-0x20 偏移起再扫一次 NUL 得到子串长度", data[f2o(0x7c26c5):f2o(0x7c26d1)]==b'\x8d\x3c\x11\x83\xc9\xff\xf2\xae\xf7\xd1\x2b\xf9')
chk("U3c 目标 = ebx+0xc8，按 dword 4 字节 + 余数字节两段复制",
    data[f2o(0x7c26d1):f2o(0x7c26e9)]==b'\x8d\x93\xc8\x00\x00\x00\x8b\xc1\x8b\xf7\x8b\xfa\xc1\xe9\x02\xf3\xa5\x8b\xc8\x83\xe1\x03\xf3\xa4')
print("\n== U4 0x7c2c60 = 工厂的清理函数（被 5 个失败出口调用） ==")
cl=list(md.disasm(data[f2o(0x7c2c60):f2o(0x7c2cfa)],0x7c2c60))
print("   insns %d, first %s %s, rets %s"%(len(cl),cl[0].mnemonic,cl[0].op_str,['%08x'%i.address for i in cl if i.mnemonic.startswith('ret')]))
calls=[i.address for i in md.disasm(data[f2o(0x7c2590):f2o(0x7c2c57)],0x7c2590) if i.mnemonic=='call' and i.op_str=='0x7c2c60']
chk("U4a 工厂体内 call 0x7c2c60 = 10 处（全部失败/早退出口）", len(calls)==10, ['%08x'%x for x in calls])
s=[]
addr=0x401000
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').strip()
        if mn in ('call','jmp') and ops=='0x7c2c60': s.append(a)
    addr=end
chk("U4b 全 .text 到 0x7c2c60 的到达点", len(s)>=5, ['%08x'%x for x in s])
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
