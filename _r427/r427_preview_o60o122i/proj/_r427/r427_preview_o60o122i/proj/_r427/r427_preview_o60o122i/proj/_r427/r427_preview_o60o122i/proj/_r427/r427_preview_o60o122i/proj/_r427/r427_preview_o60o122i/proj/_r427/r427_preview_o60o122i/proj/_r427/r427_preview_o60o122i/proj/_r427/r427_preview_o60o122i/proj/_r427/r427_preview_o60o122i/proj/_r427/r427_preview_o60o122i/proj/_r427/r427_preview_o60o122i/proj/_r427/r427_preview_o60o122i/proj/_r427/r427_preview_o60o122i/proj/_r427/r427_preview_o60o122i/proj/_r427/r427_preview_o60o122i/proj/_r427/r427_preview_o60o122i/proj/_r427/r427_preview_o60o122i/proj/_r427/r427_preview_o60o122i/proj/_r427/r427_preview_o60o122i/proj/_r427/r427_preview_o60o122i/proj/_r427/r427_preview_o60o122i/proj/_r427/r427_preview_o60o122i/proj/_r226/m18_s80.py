import capstone,hashlib,re
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
body=list(md.disasm(data[f2o(0x7c2590):f2o(0x7c2c5f)],0x7c2590))
print("=== writes/reads of [ebx+0x80] within factory 0x7c2590 ===")
for i in body:
    ops=(i.op_str or '').replace(' ','')
    if '[ebx+0x80]' in ops or '[eax+0x80]' in ops or '[esi+0x80]' in ops:
        print("  %08x %-18s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== global census: test/mov referencing +0x80 near dword[obj] bit0 logic? (whole .text lite) ===")
n=0; addr=0x401000; hits=[]
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').replace(' ','')
        if mn=='test' and ops.startswith('al,1'): hits.append((a,mn,i[3]))
    addr=end
print("  test al,1 count:",len(hits))
print()
print("=== factory: all push imm32 in body (alloc params) ===")
for i in body:
    if i.mnemonic=='push' and i.op_str.startswith('0x'): print("  %08x %-14s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
print()
print("=== factory: use of edi (=esi+0x200 out ptr)  ===")
for i in body:
    if re.search(r'\bedi\b', i.op_str or ''):
        print("  %08x %-18s %s %s"%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
