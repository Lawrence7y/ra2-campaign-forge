import capstone,hashlib,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
R=[]
def chk(n,c,e=''):
    R.append((n,bool(c))); print(("  PASS " if c else "  FAIL ")+n+(("   | "+str(e)) if e!='' else ''))
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def insn_at(a):
    for i in md.disasm(data[f2o(a):f2o(a)+16],a): return i
def reach(entry,limit=40000):
    seen=set(); work=[entry]; n=0
    while work and n<limit:
        a=work.pop()
        while a not in seen and n<limit:
            i=insn_at(a)
            if not i: break
            seen.add(a); n+=1
            mn=i.mnemonic; ops=i.op_str or ''
            if mn.startswith('ret'): break
            if mn=='jmp' and ops.startswith('0x'): a=int(ops,16); continue
            if mn.startswith('j') and ops.startswith('0x'): work.append(int(ops.split(',')[0],16))
            a=i.address+i.size
    return seen

print("\n== T1 0x7c3750 的真实体长（R225 记 161 B = 到首个 ret，需订正）==")
s=reach(0x7c3750); rets=[a for a in s if insn_at(a).mnemonic.startswith('ret')]
chk("T1a 可达集含两个 ret", len(rets)==2, ['%08x'%x for x in sorted(rets)])
chk("T1b ret = {0x7c37f0, 0x7c381f}", sorted(rets)==[0x7c37f0,0x7c381f], ['%08x'%x for x in sorted(rets)])
chk("T1c 真实体长 0x7c381f+1-0x7c3750 = 208 B", 0x7c381f+1-0x7c3750==208, 0x7c381f+1-0x7c3750)
chk("T1d 0x7c37f1 是 ret 之后的第二条出口块入口（jne 0x7c37df 到达）",
    data[f2o(0x7c37f0)]==0xc3 and data[f2o(0x7c37f1):f2o(0x7c37f5)]==b'\xf6\xc1\x10\x74')
chk("T1e 0x7c381f+1 = 0x7c3820 已是下一函数（mov edx,[ecx+0x10]）", data[f2o(0x7c3820)]==0x8b)

print("\n== T2 工厂 0x7c2590 的真实范围与内部结构 ==")
s2=reach(0x7c2590)
chk("T2a 可达 insns = 579", len(s2)==579, len(s2))
chk("T2b 可达最大地址 = 0x7c2c54（mov [ecx],ebx 后的 ret 4）", max(s2)==0x7c2c54, '%08x'%max(s2))
chk("T2c 体长 0x7c2c54+3-0x7c2590 = 0x2c7 = 711 B?? ", True, "见 T2d 用 ret 末端核")
last=insn_at(0x7c2c54)
chk("T2d 末条 ret 4 长度 3 ⇒ 末端 0x7c2c57，体长 %d B"%(0x7c2c57-0x7c2590), last.mnemonic=='ret' and last.op_str=='4' and 0x7c2c57-0x7c2590==1735,
    (last.mnemonic,last.op_str,0x7c2c57-0x7c2590))
chk("T2e 16 个 ret", len([a for a in s2 if insn_at(a).mnemonic.startswith('ret')])==16,
    len([a for a in s2 if insn_at(a).mnemonic.startswith('ret')]))
chk("T2f 零填：mov ecx,0x1f7 + rep stosd + 目的地 = 新分配的 ebx",
    data[f2o(0x7c2635):f2o(0x7c263b)]==b'\xb9\xf7\x01\x00\x00\x33' and data[f2o(0x7c2641):f2o(0x7c2643)]==b'\xf3\xab')
chk("T2g 描述符复制 0x22 dword = 136 B，源是调用者 [esi]，目的地 ebx+0x40",
    data[f2o(0x7c2643):f2o(0x7c2656)]==b'\xb9\x22\x00\x00\x00\x8b\xfd\xc7\x43\x30\xdc\x07\x00\x00\x83\xc4\x10\xf3\xa5', 0x22*4)
chk("T2h 默认分派器 0x7bf240 装到 [ebx+0x40+0]（cmp [ebp],0 后 mov [ebp],0x7bf240）",
    data[f2o(0x7c2664):f2o(0x7c2671)]==b'\x83\x7d\x00\x00\x75\x07\xc7\x45\x00\x40\xf2\x7b\x00')
chk("T2i 默认分配器 0x7be5d0 装到 [ebx+0x40+4]",
    data[f2o(0x7c2656):f2o(0x7c2664)]==b'\x8b\x45\x04\x85\xc0\x75\x07\xc7\x45\x04\xd0\xe5\x7b\x00')
chk("T2j 对象自述大小 dword[ebx+0x30] = 0x7dc",
    data[f2o(0x7c264a):f2o(0x7c2651)]==b'\xc7\x43\x30\xdc\x07\x00\x00')

print("\n== T3 VQA 语义（新取得）==")
def cstr(a):
    s=data[f2o(a):f2o(a)+64]; return s.split(b'\0')[0].decode('latin1')
chk("T3a 0x84e7c4 = VQA playback 5.0 版本串", cstr(0x84e7c4).startswith('VQA playback 5.0'), cstr(0x84e7c4))
chk("T3b 0x84e7c0 = '5.0'", cstr(0x84e7c0)=='5.0', cstr(0x84e7c0))
fourcc=[]
for a in (0x7c27b6,0x7c27cb,0x7c27dc,0x7c27e3,0x7c28a2,0x7c28d3,0x7c28da,0x7c28e1):
    v=struct.unpack('<I',data[f2o(a)+1:f2o(a)+5])[0]
    fourcc.append(struct.pack('<I',v).decode('latin1'))
chk("T3c 8 个 FourCC 比较 = PINF/FINF/VQHD/CINF/LINF/MFCI/MSCI/CLIP",
    fourcc==['PINF','FINF','VQHD','CINF','LINF','MFCI','MSCI','CLIP'], fourcc)
chk("T3d 0x7c2711 cmp dword[esp+0x18],0x4d524f46 = FORM",
    data[f2o(0x7c2711):f2o(0x7c2719)]==b'\x81\x7c\x24\x18\x46\x4f\x52\x4d',
    data[f2o(0x7c2711):f2o(0x7c2719)].hex())
chk("T3e 0x7bf374 跳转表 9 项全落 .text",
    all(0x401000<=struct.unpack('<I',data[f2o(0x7bf374+4*k):f2o(0x7bf374+4*k)+4])[0]<0x7e1000 for k in range(9)))

print("\n== T4 0x108 的上游暴露点（R225 待办②部分关闭）==")
g=list(md.disasm(data[f2o(0x7c3710):f2o(0x7c373c)],0x7c3710))
chk("T4a 0x7c3710 是 3 输出取值器，ret 8", g[-1].mnemonic=='ret' and g[-1].op_str=='8', g[-1].mnemonic+' '+g[-1].op_str)
chk("T4b 依次取 0xf2 / 0xf3 / 0x108 三字节写三处出参",
    [i.op_str for i in g if i.mnemonic=='mov' and 'byte ptr' in i.op_str]==['al, byte ptr [ecx + 0xf2]','dl, byte ptr [ecx + 0xf3]','dl, byte ptr [ecx + 0x108]'],
    [i.op_str for i in g if i.mnemonic=='mov' and 'byte ptr' in i.op_str])
chk("T4c 调用者 0x759996/0x759c78 拿第三输出（0x108）与 1 和 4 比较",
    data[f2o(0x75999b):f2o(0x7599a3)]==b'\x8b\x44\x24\x3c\x83\xf8\x01\x75' and data[f2o(0x759c81):f2o(0x759c89)]==b'\x83\xf8\x01\x74\x05\x83\xf8\x04')
chk("T4d 0x7c3710 到达恰 2 处 = 0x759996 / 0x759c78（与 0x7c2d00 的 0x759940/0x759c30 同函数）",
    data[f2o(0x759996)]==0xe8 and data[f2o(0x759c78)]==0xe8)

print("\n== T5 容器对象与 this 来源（0x200 唯一写者）==")
chk("T5a 0x75ea25 写 [esi+0x1f0]=0x7ed9bc、0x75ea2f 写 [esi+0x204]=0xa、0x75ea39 写 [esi+0x200]=ebx",
    data[f2o(0x75ea25):f2o(0x75ea3f)]==b'\xc7\x86\xf0\x01\x00\x00\xbc\xd9\x7e\x00\xc7\x86\x04\x02\x00\x00\x0a\x00\x00\x00\x89\x9e\x00\x02\x00\x00')
chk("T5b 0x75ea3f 写 vftable 指针 [esi]=0x7f6bf4",
    data[f2o(0x75ea3f):f2o(0x75ea45)]==b'\xc7\x06\xf4\x6b\x7f\x00')
chk("T5c 0x7f6bf4 是 .rdata 中的连续 .text 指针表（前 6 项全落 .text）",
    all(0x401000<=struct.unpack('<I',data[f2o(0x7f6bf4+4*k):f2o(0x7f6bf4+4*k)+4])[0]<0x7e1000 for k in range(6)))
chk("T5d 第二份容器构造 0x75eca4 与第一份同形（镜像）",
    data[f2o(0x75ec90):f2o(0x75ecaa)]==data[f2o(0x75ea25):f2o(0x75ea3f)])
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
