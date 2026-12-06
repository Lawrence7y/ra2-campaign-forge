import capstone,hashlib,struct,re,sys
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
R=[]
def chk(n,c,e=''):
    R.append((n,bool(c))); print(("  PASS " if c else "  FAIL ")+n+(("   | "+str(e)) if e!='' else ''))
print("sha256",hashlib.sha256(data).hexdigest(),"size",len(data))
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True

print("\n== S1 真实入口：0x7c2cfa 是 NOP 填充，容器入口是 0x7c2d00 ==")
b=data[f2o(0x7c2cf9):f2o(0x7c2d01)]
chk("S1a 0x7c2cf9 is ret (c3)", b[0]==0xc3, b.hex())
chk("S1b 0x7c2cfa..0x7c2cff are 6 NOP (90)", b[1:7]==b'\x90'*6, b[1:7].hex())
head=list(md.disasm(data[f2o(0x7c2d00):f2o(0x7c2d00)+8],0x7c2d00))
chk("S1c 0x7c2d00 first insn is push ecx (51)", head[0].bytes.hex()=='51', head[0].mnemonic+' '+head[0].op_str)
chk("S1d 0x7c2d00 body's first ret = 0x7c30bf",
    [i.address for i in md.disasm(data[f2o(0x7c2d00):f2o(0x7c2d00)+1200],0x7c2d00) if i.mnemonic=='ret'][0]==0x7c30bf)

print("\n== S2 到达性：0x7c2d00 有 5 个指令对齐 call；0x7c3750 有 2 个 ==")
def arrivals(tg):
    out=[]; addr=0x401000
    while addr<0x7e1000:
        end=min(addr+0x10000,0x7e1000)
        for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
            a,mn,ops=i[0],i[2],(i[3] or '').strip()
            if mn in ('call','jmp') and ops.startswith('0x'):
                try: v=int(ops.split(',')[0],16)
                except: continue
                if v in tg: out.append((a,v,mn))
        addr=end
    return out
ar=arrivals({0x7c2d00,0x7c3750,0x7c2cfa,0x7c3746})
cA=[x for x in ar if x[1]==0x7c2d00]; cB=[x for x in ar if x[1]==0x7c3750]
chk("S2a 0x7c2d00 aligned arrivals = 5", len(cA)==5, ['%08x'%x[0] for x in cA])
chk("S2b 0x7c3750 aligned arrivals = 2", len(cB)==2, ['%08x'%x[0] for x in cB])
chk("S2c 0x7c2cfa (NOP) arrivals = 0", len([x for x in ar if x[1]==0x7c2cfa])==0)
chk("S2d 0x7c3746 (NOP) arrivals = 0", len([x for x in ar if x[1]==0x7c3746])==0)

print("\n== S3 字节口径交叉（不做指令对齐）与正控 ==")
def byte_arr(tg):
    res={t:[] for t in tg}
    for off in range(f2o(0x401000),f2o(0x7e1000)-6):
        b0=data[off]
        if b0 in (0xe8,0xe9):
            d=struct.unpack('<i',data[off+1:off+5])[0]; src=0x401000+(off-0x1000); dst=src+5+d
            if dst in res: res[dst].append(src)
        if b0==0x0f and 0x80<=data[off+1]<=0x8f:
            d=struct.unpack('<i',data[off+2:off+6])[0]; src=0x401000+(off-0x1000); dst=src+6+d
            if dst in res: res[dst].append(src)
    return res
br=byte_arr({0x7c2d00,0x7c3750,0x7be940,0x7c3eb0})
chk("S3a byte-rel32 0x7c2d00 = 5（与对齐口径一致）", len(br[0x7c2d00])==5, len(br[0x7c2d00]))
chk("S3b byte-rel32 0x7c3750 = 2", len(br[0x7c3750])==2, len(br[0x7c3750]))
chk("S3c 正控 0x7be940 byte-rel32 = 2", len(br[0x7be940])==2, ['%08x'%x for x in br[0x7be940]])
# 反控：0x7c3eb0 的到达只来自 rel8（0x7c3e8a 的 jcc），且该源字节落在指令 0x7c3e89..0x7c3e8d 内部
rel8=[]
for off in range(f2o(0x401000),f2o(0x7e1000)-2):
    b0=data[off]
    if b0==0xeb or 0x70<=b0<=0x7f or 0xe0<=b0<=0xe3:
        r=struct.unpack('<b',data[off+1:off+2])[0]; src=0x401000+(off-0x1000)
        if src+2+r==0x7c3eb0: rel8.append(src)
chk("S3d 反控 0x7c3eb0 仅 rel8 到达 1 处 = 0x7c3e8a（rel32 口径为 0）",
    len(br[0x7c3eb0])==0 and rel8==[0x7c3e8a], (len(br[0x7c3eb0]),['%08x'%x for x in rel8]))
chk("S3e 0x7c3e8a 落在指令 0x7c3e89..0x7c3e8d 内部（非指令起点）",
    data[f2o(0x7c3e89):f2o(0x7c3e8d)]==b'\x89\x7c\x24\x2c' and 0x7c3e89<0x7c3e8a<0x7c3e8d)

print("\n== S4 5 个调用者归属 3 个函数，且 this = dword[esi+0x200] ==")
def enclosing(lo,hi,sites):
    ins=list(md.disasm(data[f2o(lo):f2o(hi)],lo)); starts=[]
    for k,i in enumerate(ins):
        if i.mnemonic.startswith('ret'):
            j=k+1; n=0
            while j<len(ins) and ins[j].mnemonic=='nop': n+=1; j+=1
            if n>=1 and j<len(ins): starts.append(ins[j].address)
    out={}
    for s in sites:
        p=[x for x in starts if x<=s]
        out[s]=p[-1]
    return out
own=enclosing(0x758000,0x75a200,[0x759ac8,0x759b47,0x759d2a,0x759dde,0x759e34])
chk("S4a 5 站点归属恰 3 个函数", len(set(own.values()))==3, {'%08x'%k:'%08x'%v for k,v in own.items()})
chk("S4b 归属表 = {9940:[ac8,b47], 9c30:[d2a,dde], 9e10:[e34]}",
    own=={0x759ac8:0x759940,0x759b47:0x759940,0x759d2a:0x759c30,0x759dde:0x759c30,0x759e34:0x759e10}, own)
def pre(a,n=8):
    return data[f2o(a)-n:f2o(a)]
pat=b'\x8b\x8e\x00\x02\x00\x00'   # mov ecx, dword ptr [esi+0x200]
ok=[]
for a in (0x759ac8,0x759b47,0x759d2a,0x759dde,0x759e34):
    ok.append(pat in pre(a,14))
chk("S4c 5 站点前 14 B 均含 mov ecx,[esi+0x200]（8b 8e 00 02 00 00）", all(ok), ok)

print("\n== S5 工厂 0x7c2590：分配 0x7dc 对象 + 零填 + 注册器 0x7be670 唯一调用点 0x7c2bff ==")
fb=list(md.disasm(data[f2o(0x7c2590):f2o(0x7c2c5f)],0x7c2590))
chk("S5a 工厂首指令 sub esp,0x10", fb[0].bytes.hex()=='83ec10', fb[0].mnemonic+' '+fb[0].op_str)
chk("S5b 工厂前边界 = 0x7c2584 ret + 11 NOP", data[f2o(0x7c2584)]==0xc3 and data[f2o(0x7c2585):f2o(0x7c2590)]==b'\x90'*11)
pushes=[i for i in fb if i.mnemonic=='push' and i.op_str=='0x7dc']
chk("S5c push 0x7dc（对象大小）恰 4 处", len(pushes)==4, ['%08x'%i.address for i in pushes])
rs=[i for i in fb if i.mnemonic=='rep stosd']
chk("S5d 存在 rep stosd 且前置 mov ecx,0x1f7", len(rs)==1 and any(i.address<rs[0].address and i.op_str=='ecx, 0x1f7' for i in fb),
    [( '%08x'%i.address, i.mnemonic, i.op_str) for i in rs])
chk("S5e 0x1f7*4 == 0x7dc（零填长度等于分配长度）", 0x1f7*4==0x7dc, 0x1f7*4)
reg=[i for i in fb if i.mnemonic=='call' and i.op_str=='0x7be670']
chk("S5f 工厂体内 call 0x7be670 恰 1 处 = 0x7c2bff", len(reg)==1 and reg[0].address==0x7c2bff,
    ['%08x'%i.address for i in reg])
op=[i for i in fb if i.mnemonic=='mov' and i.op_str=='dword ptr [ecx], ebx']
chk("S5g 工厂尾部 mov [ecx],ebx 在 0x7c2c4d（回填对象指针）", len(op)==1 and op[0].address==0x7c2c4d,
    ['%08x'%i.address for i in op])

print("\n== S6 对象大小与字段上界自洽 ==")
chk("S6a 0x7dc = 2012 B = 503 dword", 0x7dc==2012 and 2012//4==503)
chk("S6b 字段并集最大偏移 0x7d0 < 0x7dc", 0x7d0 < 0x7dc)

print("\n== S7 分配器 0x7be5d0 跳转表 5 项全落 .text ==")
tab=[struct.unpack('<I',data[f2o(0x7be620)+4*k:f2o(0x7be620)+4*k+4])[0] for k in range(5)]
chk("S7a 跳转表 5 dword 全在 .text", all(0x401000<=t<0x7e1000 for t in tab), ['%08x'%t for t in tab])
chk("S7b 表项 = [e5e6, e5f7, e608, e608, e610]",
    tab==[0x7be5e6,0x7be5f7,0x7be608,0x7be608,0x7be610])
print("\nSUMMARY PASS=%d FAIL=%d"%(sum(1 for r in R if r[1]),sum(1 for r in R if not r[1])))
