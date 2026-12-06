import capstone,hashlib,re,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
fb=list(md.disasm(data[f2o(0x7c2590):f2o(0x7c2c5f)],0x7c2590))
print("=== factory 0x7c2590: accesses to obj+0xf2/0xf3/0xea/0x108/0x80 (ebx base) ===")
for i in fb:
    o=(i.op_str or '').replace(' ','')
    for fld in ('+0xf2]','+0xf3]','+0xea]','+0x108]','+0x80]'):
        if fld in o and '[ebx' in o:
            print("  %08x %-18s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== factory: ALL [ebx+..] and [ebp+..] field mentions ===")
seen={}
for i in fb:
    for m in re.finditer(r'\[(ebx|ebp)(?: \+ (0x[0-9a-f]+))?\]', i.op_str or ''):
        b=m.group(1); off=m.group(2)
        seen.setdefault((b,off),[]).append((i.address,i.mnemonic+' '+i.op_str))
for k in sorted(seen, key=lambda x:(x[0],int(x[1],16) if x[1] else -1)):
    v=seen[k]
    print("  %s+%s  %d sites  first: %08x %s"%(k[0],k[1],len(v),v[0][0],v[0][1]))
print()
print("=== who calls 0x7597a0 (factory caller) ===")
arr=[]; addr=0x401000
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').strip()
        if mn in ('call','jmp') and ops=='0x7597a0': arr.append(a)
    addr=end
print("  count",len(arr),['%08x'%x for x in arr])
